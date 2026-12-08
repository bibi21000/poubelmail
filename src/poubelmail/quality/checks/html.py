"""Checks of the HTML part: validity, forbidden elements, hidden text, images, links."""

from __future__ import annotations

import re
from collections.abc import Iterator

from poubelmail.quality.checks._common import (
    URL_SHORTENERS,
    is_ip,
    is_non_public_host,
)
from poubelmail.quality.context import MailContext
from poubelmail.quality.html_doc import url_host
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "content"
_EVENT_ATTR = re.compile(r"^on[a-z]+$")
_URL_IN_TEXT = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_DOMAIN_TEXT = re.compile(
    r"^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#].*)?$", re.I
)
_BASE_DOMAIN = re.compile(r"[^.]+\.[^.]+$")


def _registered(host: str) -> str:
    """Approximate registered domain: the last two labels (the last three for ``co.uk``)."""
    host = host.lower().removeprefix("www.")
    labels = host.split(".")
    if (
        len(labels) >= 3
        and labels[-2] in ("co", "com", "org", "net", "gov", "ac")
        and len(labels[-1]) == 2
    ):
        return ".".join(labels[-3:])
    match = _BASE_DOMAIN.search(host)
    return match.group(0) if match else host


def all_urls(ctx: MailContext) -> list[str]:
    """Every http(s) URL of the message: HTML links and URLs written in the text part."""
    urls = [link.href.strip() for link in ctx.html_doc.links if link.href.strip()]
    urls.extend(m.group(0).rstrip(".,;:!?)") for m in _URL_IN_TEXT.finditer(ctx.text))
    return [u for u in urls if u.lower().startswith(("http://", "https://", "www."))]


@check("html.document", category=CAT, description="Well-formedness of the HTML")
def document(ctx: MailContext) -> Iterator[F]:
    """Well-formedness and completeness of the HTML document."""
    if not ctx.html.strip():
        return
    doc = ctx.html_doc
    if doc.problems:
        unique = list(dict.fromkeys(doc.problems))
        yield F(
            "html.malformed", S.MAJOR if len(doc.problems) >= 3 else S.MINOR,
            f"The HTML is not well formed ({len(doc.problems)} problem(s))",
            detail="; ".join(unique[:8]) + ("; ..." if len(unique) > 8 else ""),
            recommendation="Validate the HTML: close every element and remove stray end tags.",
        )  # fmt: skip
    missing = []
    if not doc.has_doctype:
        missing.append("DOCTYPE")
    for tag in ("html", "head", "body", "title"):
        if not doc.count(tag):
            missing.append(f"<{tag}>")
    if missing:
        yield F(
            "html.incomplete_document", S.MINOR, "The HTML is not a complete document",
            detail="Missing: " + ", ".join(missing),
            recommendation="Send a full document: DOCTYPE, <html>, <head> with <title>, <body>.",
        )  # fmt: skip
    visible = len(doc.visible_text)
    if doc.size > 5 * 1024 and visible / doc.size < 0.05:
        yield F(
            "html.low_text_ratio", S.MINOR,
            f"Only {visible / doc.size:.1%} of the HTML is visible text",
            detail="Mostly markup and styles: a pattern of image-based or template-heavy spam.",
            recommendation="Add real text content, simplify the markup.",
        )  # fmt: skip


@check("html.forbidden", category=CAT, description="Elements that mail clients and filters block")
def forbidden(ctx: MailContext) -> Iterator[F]:
    """Elements that mail clients strip and that filters punish."""
    if not ctx.html.strip():
        return
    doc = ctx.html_doc
    if doc.count("script"):
        yield F(
            "html.script", S.CRITICAL, "The HTML contains <script>",
            detail="No mail client runs scripts; their presence is a strong malware signal.",
            recommendation="Remove all JavaScript.",
        )  # fmt: skip
    embedded = [
        t for t in ("iframe", "object", "embed", "applet", "frame", "frameset") if doc.count(t)
    ]
    if embedded:
        yield F(
            "html.embedded_object", S.CRITICAL,
            "The HTML embeds active content: " + ", ".join(f"<{t}>" for t in embedded),
            recommendation="Remove iframes, objects and embeds; link to the content instead.",
        )  # fmt: skip
    if doc.count("form", "input", "button", "select", "textarea"):
        yield F(
            "html.form", S.MAJOR, "The HTML contains a form",
            detail="Forms do not work in most mail clients and are used by phishing.",
            recommendation="Replace the form with a link to a web page.",
        )  # fmt: skip
    if any(
        link.href.strip().lower().startswith(("javascript:", "vbscript:", "data:text/html"))
        for link in doc.links
    ):
        yield F(
            "html.javascript_url", S.CRITICAL, "A link uses a javascript: or data: URL",
            recommendation="Use plain https:// links.",
        )  # fmt: skip
    if any(
        tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh"
        for tag, attrs in doc.elements
    ):
        yield F(
            "html.meta_refresh", S.CRITICAL, "The HTML redirects with <meta http-equiv=refresh>",
            recommendation="Remove the redirect.",
        )  # fmt: skip
    handlers = sorted({a for _tag, attrs in doc.elements for a in attrs if _EVENT_ATTR.match(a)})
    if handlers:
        yield F(
            "html.event_handlers", S.MAJOR, "The HTML uses JavaScript event attributes",
            detail=", ".join(handlers),
            recommendation="Remove onclick/onload/... attributes.",
        )  # fmt: skip
    external_css = (
        any(
            tag == "link" and "stylesheet" in attrs.get("rel", "").lower()
            for tag, attrs in doc.elements
        )
        or "@import" in doc.style_text.lower()
    )
    if external_css:
        yield F(
            "html.external_stylesheet", S.MAJOR, "The HTML loads an external stylesheet",
            detail="Mail clients do not fetch external CSS; the message looks broken.",
            recommendation="Inline the CSS (style attributes) or use a <style> block.",
        )  # fmt: skip
    if doc.count("base"):
        yield F(
            "html.base_tag", S.MAJOR, "The HTML has a <base> tag",
            detail="It rewrites every relative link and is used to hide link targets.",
            recommendation="Remove <base> and use absolute URLs.",
        )  # fmt: skip
    if doc.count("video", "audio"):
        yield F(
            "html.media_tags", S.MINOR, "The HTML uses <video> or <audio>",
            detail="Only a few clients play them, and filters see them as suspicious.",
            recommendation="Use a thumbnail image that links to the media page.",
        )  # fmt: skip


@check("html.hidden", category=CAT, description="Text hidden from the reader")
def hidden_text(ctx: MailContext) -> Iterator[F]:
    """Text that is in the HTML but hidden from the reader."""
    if not ctx.html.strip():
        return
    hidden = ctx.html_doc.hidden_text
    if not hidden:
        return
    total = sum(len(text) for text, _reason in hidden)
    yield F(
        "html.hidden_text", S.MAJOR if total > 150 else S.MINOR,
        f"The HTML contains {total} characters of hidden text",
        detail=f"{hidden[0][1]}: {hidden[0][0][:80]!r}",
        recommendation="Remove hidden text. A short pre-header is tolerated, keywords are not "
        "(Gmail lists hidden content as deceptive).",
    )  # fmt: skip


@check("html.images", category=CAT, description="Images: alternative text, sources, tracking")
def images(ctx: MailContext) -> Iterator[F]:
    """Images: alternative text, sources, tracking pixels, image-only messages."""
    if not ctx.html.strip():
        return
    doc = ctx.html_doc
    pictures = doc.images
    if not pictures:
        return
    if len(doc.visible_text) < 50:
        yield F(
            "html.images.image_only", S.MAJOR, "The message is made of images with almost no text",
            detail="Image-only messages hide their content from filters and are heavily penalised.",
            recommendation="Add real text: at least a few sentences next to the images.",
        )  # fmt: skip
    missing_alt = [i for i in pictures if "alt" not in i]
    if missing_alt:
        yield F(
            "html.images.no_alt", S.MINOR, f"{len(missing_alt)} image(s) have no alt text",
            detail="Most clients block images by default; alt text is what the reader sees.",
            recommendation="Add an alt attribute to every <img>.",
        )  # fmt: skip
    sources = [i.get("src", "").strip() for i in pictures]
    if any(s.lower().startswith("data:") for s in sources):
        yield F(
            "html.images.data_uri", S.MAJOR, "Images are embedded as data: URIs",
            detail="Gmail and Outlook do not display them, and they bloat the message.",
            recommendation="Host the images, or attach them and reference them with cid:.",
        )  # fmt: skip
    if any(s.lower().startswith("http://") for s in sources):
        yield F(
            "html.images.http", S.MINOR, "Images are loaded over plain http://",
            recommendation="Serve the images over https://.",
        )  # fmt: skip
    if any(
        s and "://" not in s and not s.lower().startswith(("cid:", "data:", "//")) for s in sources
    ):
        yield F(
            "html.images.relative", S.MAJOR, "Some images use relative URLs",
            detail="They cannot load outside your web site: the message shows broken images.",
            recommendation="Use absolute https:// URLs.",
        )  # fmt: skip
    attached_ids = {
        str(p.get("Content-ID", "")).strip("<> ") for p in ctx.msg.walk() if p.get("Content-ID")
    }
    missing_cid = [s for s in sources if s.lower().startswith("cid:") and s[4:] not in attached_ids]
    if missing_cid:
        yield F(
            "html.images.cid_missing", S.MAJOR,
            f"{len(missing_cid)} cid: image(s) have no matching attachment",
            detail=", ".join(missing_cid[:5]),
            recommendation="Attach the inline images with a matching Content-ID.",
        )  # fmt: skip
    tiny = [
        i for i in pictures
        if i.get("width", "").strip() in ("0", "1") or i.get("height", "").strip() in ("0", "1")
    ]  # fmt: skip
    if tiny:
        yield F(
            "html.images.tracking_pixel", S.MINOR, "The HTML contains a tracking pixel",
            detail="1x1 images are blocked by privacy features (Apple Mail Privacy Protection...).",
            recommendation="Do not rely on tracking pixels; they hurt trust without giving "
            "reliable data.",
        )  # fmt: skip
    if len(pictures) > 15:
        yield F(
            "html.images.too_many", S.MINOR, f"The HTML has {len(pictures)} images",
            recommendation="Use fewer images.",
        )  # fmt: skip


@check("content.links", category=CAT, description="Links: shorteners, IP addresses, mismatches")
def links(ctx: MailContext) -> Iterator[F]:
    """Links in the HTML and in the text: shorteners, IP addresses, mismatched text."""
    urls = all_urls(ctx)
    empty = [link for link in ctx.html_doc.links if link.href.strip() in ("", "#")]
    if empty:
        yield F(
            "html.links.empty", S.MINOR, f"{len(empty)} link(s) have an empty target",
            recommendation="Give every link a real URL.",
        )  # fmt: skip
    if not urls:
        return
    from urllib.parse import urlsplit

    hosts = []
    for url in urls:
        normalised = url if "://" in url else "http://" + url
        hosts.append((url, url_host(normalised), urlsplit(normalised)))
    userinfo = [u for u, _h, parts in hosts if parts.username is not None]
    if userinfo:
        yield F(
            "html.links.userinfo", S.CRITICAL, "A link hides its real host behind 'user@'",
            detail=userinfo[0][:100],
            recommendation="Never write links as https://trusted.com@evil.com/.",
        )  # fmt: skip
    ip_links = [u for u, h, _p in hosts if h and is_ip(h)]
    if ip_links:
        yield F(
            "html.links.ip_address", S.MAJOR, "A link points to a raw IP address",
            detail=ip_links[0][:100],
            recommendation="Link to your domain name.",
        )  # fmt: skip
    short = sorted({h for _u, h, _p in hosts if h in URL_SHORTENERS})
    if short:
        yield F(
            "html.links.shortener", S.MAJOR, "The message uses URL shorteners",
            detail=", ".join(short),
            recommendation="Use full links on your own domain: shorteners are abused by spammers "
            "and Gmail asks for visible, understandable links.",
        )  # fmt: skip
    private = sorted({h for _u, h, _p in hosts if h and not is_ip(h) and is_non_public_host(h)})
    if private:
        yield F(
            "html.links.non_public_host", S.MAJOR, "Links point to hosts that are not public",
            detail=", ".join(private[:5]),
            recommendation="Link to public https:// URLs of your real domain.",
        )  # fmt: skip
    if any(u.lower().startswith("http://") for u in urls):
        yield F(
            "html.links.http", S.MINOR, "Some links use plain http://",
            recommendation="Use https:// links.",
        )  # fmt: skip
    if any("xn--" in h for _u, h, _p in hosts):
        yield F(
            "html.links.punycode", S.MINOR, "A link uses an internationalised (xn--) domain",
            detail="Look-alike domains are a phishing technique; filters score them.",
            recommendation="Use a plain ASCII domain for your links.",
        )  # fmt: skip
    if len(urls) > 25:
        yield F(
            "html.links.too_many", S.MINOR, f"The message has {len(urls)} links",
            recommendation="Keep the number of links low (a handful for transactional mail).",
        )  # fmt: skip
    deceptive = []
    for link in ctx.html_doc.links:
        shown = _DOMAIN_TEXT.match(link.text.strip())
        target = (
            url_host(link.href) if link.href.lower().startswith(("http://", "https://")) else ""
        )
        if shown and target and _registered(shown.group(1)) != _registered(target):
            deceptive.append(f"{link.text.strip()[:60]!r} -> {target}")
    if deceptive:
        yield F(
            "html.links.deceptive", S.MAJOR, "A link shows one address and goes to another",
            detail="; ".join(deceptive[:3]),
            recommendation="Make the visible link text match the real destination domain.",
        )  # fmt: skip
