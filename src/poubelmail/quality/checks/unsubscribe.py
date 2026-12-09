"""Unsubscribe checks for bulk mail (RFC 2369, RFC 8058, Gmail/Yahoo sender rules)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from poubelmail.quality.checks.auth import dkim_signatures
from poubelmail.quality.checks.html import _registered
from poubelmail.quality.context import MailContext
from poubelmail.quality.html_doc import url_host
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "unsubscribe"
_URIS = re.compile(r"<([^<>]*)>")
# Words that make a link (its text or its address) an unsubscribe link.
_UNSUB_WORDS = re.compile(
    r"unsub|opt[- ]?out|remove[- ]me|manage[- ]?(?:your[- ]?)?(?:email[- ]?)?"
    r"(?:preferences|subscriptions?)|email[- ]?preferences|d[ée]sabonn|d[ée]sinscri|"
    r"se[- ]d[ée]sabonner|g[ée]rer[- ](?:vos|mes)[- ]pr[ée]f[ée]rences|abbestellen|abmelden|"
    r"newsletter[- ]abbestell|darse[- ]de[- ]baja|cancelar[- ]suscripci",
    re.IGNORECASE,
)
_URL = re.compile(r"(?:https?://|mailto:)[^\s<>\"'\])]+", re.IGNORECASE)
# A template variable the mailing software did not replace: {{unsubscribe_url}}, %unsub%, *|UNSUB|*
_PLACEHOLDER = re.compile(
    r"\{\{[^}]*unsub[^}]*\}\}|\{%[^%]*unsub[^%]*%\}|%\w*unsub\w*%|\*\|\s*unsub\w*\s*\|\*|"
    r"\$\{[^}]*unsub[^}]*\}|\[\[?[^\]\s]*unsub[^\]\s]*\]\]?|<%=?[^%]*unsub[^%]*%>|"
    r"\[(?:unsubscribe|unsub)[_ -]?(?:url|link)\]",
    re.IGNORECASE,
)
_EMPTY_HREFS = ("", "#", "javascript:void(0)", "javascript:;", "about:blank")


@check("unsubscribe.bulk", category=CAT, description="List-Unsubscribe and one-click unsubscribe")
def unsubscribe(ctx: MailContext) -> Iterator[F]:
    """List-Unsubscribe and one-click unsubscribe (RFC 2369, RFC 8058) for bulk mail."""
    header = ctx.header("List-Unsubscribe")
    post = ctx.header("List-Unsubscribe-Post")
    if ctx.requested_mail_type == "auto":
        if ctx.is_bulk:
            yield F(
                "unsubscribe.detected_bulk", S.INFO, "The message was treated as bulk mail",
                detail="It " + " and ".join(ctx.bulk_signals) + ". Bulk senders must offer a "
                "one-click unsubscribe; use type=transactional to analyse it as one-to-one mail.",
            )  # fmt: skip
        else:
            yield F(
                "unsubscribe.detected_transactional", S.INFO,
                "The message was treated as transactional (one-to-one) mail",
                detail="No bulk signal was found. Marketing or newsletters must be analysed "
                "with type=bulk: they need List-Unsubscribe headers.",
            )  # fmt: skip
    if not ctx.is_bulk:
        return
    if not header:
        yield F(
            "unsubscribe.missing_header", S.MAJOR, "The List-Unsubscribe header is missing",
            detail="Gmail, Yahoo and Outlook.com require it for bulk and marketing mail.",
            recommendation="Add 'List-Unsubscribe: <https://example.com/unsubscribe/token>, "
            "<mailto:unsubscribe@example.com>'.",
            location="List-Unsubscribe",
        )  # fmt: skip
    else:
        uris = _URIS.findall(header)
        if not uris or any(
            not u.lower().startswith(("mailto:", "http://", "https://")) for u in uris
        ):
            yield F(
                "unsubscribe.invalid_header", S.MAJOR, "The List-Unsubscribe header is malformed",
                detail=header[:120],
                recommendation="Use URIs in angle brackets: <https://...>, <mailto:...>.",
                location="List-Unsubscribe",
            )  # fmt: skip
        elif all(u.lower().startswith("http://") for u in uris):
            yield F(
                "unsubscribe.insecure_url", S.MINOR, "The unsubscribe URL is not https",
                recommendation="Use an https:// unsubscribe URL.",
                location="List-Unsubscribe",
            )  # fmt: skip
        https = any(u.lower().startswith("https://") for u in uris)
        if post is None:
            yield F(
                "unsubscribe.missing_one_click", S.MAJOR,
                "One-click unsubscribe is not supported (List-Unsubscribe-Post is missing)",
                detail="Gmail and Yahoo require RFC 8058 one-click unsubscribe from bulk senders.",
                recommendation="Add 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' and an "
                "https URL in List-Unsubscribe that accepts a POST.",
                location="List-Unsubscribe-Post",
            )  # fmt: skip
        else:
            if post.strip().lower() != "list-unsubscribe=one-click" or not https:
                yield F(
                    "unsubscribe.one_click_invalid", S.MAJOR, "One-click unsubscribe is invalid",
                    detail="The value must be exactly 'List-Unsubscribe=One-Click' and "
                    "List-Unsubscribe must contain an https URL.",
                    recommendation="Fix List-Unsubscribe-Post and give an https unsubscribe URL.",
                    location="List-Unsubscribe-Post",
                )  # fmt: skip
            covered = any(
                {"list-unsubscribe", "list-unsubscribe-post"} <= set(s.signed_headers)
                for s in dkim_signatures(ctx)
            )
            if not covered:
                yield F(
                    "unsubscribe.one_click_unsigned", S.MAJOR,
                    "The one-click headers are not covered by a DKIM signature",
                    detail="RFC 8058 requires List-Unsubscribe and List-Unsubscribe-Post to be "
                    "signed, otherwise receivers ignore them.",
                    recommendation="Add both headers to the h= tag of the DKIM signature.",
                    location="DKIM-Signature",
                )  # fmt: skip


def _text_links(text: str) -> list[str]:
    """The URLs of a plain-text body that are the unsubscribe link: they mention it themselves
    or sit on the line of (or just under) a line that mentions it."""
    lines = text.splitlines()
    found: list[str] = []
    for index, line in enumerate(lines):
        for url in _URL.findall(line):
            context = " ".join(lines[max(0, index - 1) : index + 1])
            if _UNSUB_WORDS.search(url) or _UNSUB_WORDS.search(context):
                found.append(url.rstrip(".,;"))
    return found


def unsubscribe_links(ctx: MailContext) -> tuple[list[str], list[str]]:
    """The unsubscribe links of the HTML part and of the plain-text part."""
    html_links = [
        link.href.strip()
        for link in ctx.html_doc.links
        if link.href.strip().lower().startswith(("http://", "https://", "mailto:"))
        and _UNSUB_WORDS.search(f"{link.text} {link.href}")
    ]
    return html_links, _text_links(ctx.text)


@check(
    "unsubscribe.link",
    category=CAT,
    description="A real, visible unsubscribe link in the body of bulk mail",
)
def unsubscribe_link(ctx: MailContext) -> Iterator[F]:
    """Bulk mail must contain a working unsubscribe link, in every part of the message."""
    if not ctx.is_bulk:
        return
    html_links, text_links = unsubscribe_links(ctx)
    links = html_links + text_links
    body = f"{ctx.text}\n{ctx.html_doc.visible_text}"
    placeholders = [
        m.group(0)
        for m in _PLACEHOLDER.finditer(
            f"{body}\n{' '.join(link.href for link in ctx.html_doc.links)}"
        )
    ]
    dead = [
        link.text.strip()[:40] or link.href
        for link in ctx.html_doc.links
        if link.href.strip().lower() in _EMPTY_HREFS and _UNSUB_WORDS.search(link.text)
    ]
    if placeholders or dead:
        yield F(
            "unsubscribe.link.placeholder", S.MAJOR,
            "The unsubscribe link is an unreplaced template variable or an empty link",
            detail=", ".join(dict.fromkeys(placeholders + dead))[:120],
            recommendation="Check the template: every recipient needs a real, personal "
            "unsubscribe URL.",
        )  # fmt: skip
    if not links and not (placeholders or dead):
        if _UNSUB_WORDS.search(body):
            yield F(
                "unsubscribe.link.not_a_link", S.MAJOR,
                "The body talks about unsubscribing but contains no unsubscribe link",
                detail="The word is there, a clickable address is not.",
                recommendation="Turn it into a link to https://.../unsubscribe/<token> "
                "(or a mailto: link) in the footer.",
            )  # fmt: skip
        else:
            yield F(
                "unsubscribe.link.missing", S.MAJOR, "The body has no unsubscribe link",
                detail="Gmail, Yahoo and Apple ask for a clearly visible unsubscribe link in "
                "the body of bulk and marketing mail, besides the List-Unsubscribe header.",
                recommendation="Add an unsubscribe link in the footer of the message.",
            )  # fmt: skip
        return
    if html_links and ctx.text.strip() and not text_links:
        yield F(
            "unsubscribe.link.missing_in_text", S.MINOR,
            "The plain-text part has no unsubscribe link",
            detail="Only the HTML part has one: readers of the text version cannot unsubscribe.",
            recommendation="Repeat the unsubscribe URL in the text/plain part.",
        )  # fmt: skip
    if text_links and ctx.html and not html_links:
        yield F(
            "unsubscribe.link.missing_in_html", S.MINOR,
            "The HTML part has no unsubscribe link",
            detail="Only the plain-text part has one.",
            recommendation="Add the unsubscribe link to the HTML part too.",
        )  # fmt: skip
    web = [u for u in links if u.lower().startswith(("http://", "https://"))]
    if web and all(u.lower().startswith("http://") for u in web):
        yield F(
            "unsubscribe.link.insecure", S.MINOR, "The unsubscribe link is not https",
            detail=web[0][:100],
            recommendation="Use an https:// unsubscribe URL.",
        )  # fmt: skip
    header_hosts = {
        _registered(h)
        for uri in _URIS.findall(ctx.header("List-Unsubscribe") or "")
        if (h := url_host(uri))
    }
    body_hosts = {_registered(h) for u in web if (h := url_host(u))}
    if header_hosts and body_hosts and header_hosts.isdisjoint(body_hosts):
        yield F(
            "unsubscribe.link.host_mismatch", S.MINOR,
            "The unsubscribe link of the body and the List-Unsubscribe header point to "
            "different domains",
            detail=f"body: {', '.join(sorted(body_hosts))}; "
            f"header: {', '.join(sorted(header_hosts))}",
            recommendation="Use the same unsubscribe service in the header and in the body.",
        )  # fmt: skip
