"""Checks of the MIME structure: parts, charsets, encodings, text/HTML alternatives."""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterator
from email.message import EmailMessage

from poubelmail.quality.context import MailContext
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "structure"
_WORD = re.compile(r"[^\W\d_]{3,}", re.UNICODE)


def _parts(msg: EmailMessage) -> list[EmailMessage]:
    return [p for p in msg.walk() if isinstance(p, EmailMessage)]


def _depth(msg: EmailMessage) -> int:
    def walk(part, level: int) -> int:
        if not part.is_multipart():
            return level
        return max((walk(sub, level + 1) for sub in part.iter_parts()), default=level)

    return walk(msg, 1)


@check("mime.body", category=CAT, description="The message has a readable body")
def body_present(ctx: MailContext) -> Iterator[F]:
    """The message has a readable body, with a plain-text version."""
    text, html = ctx.text.strip(), ctx.html.strip()
    attachments = ctx.parsed.attachments
    if not text and not html:
        yield F(
            "mime.no_body", S.CRITICAL if not attachments else S.MAJOR,
            "The message has no text and no HTML body",
            detail="Empty messages (or messages that only carry attachments) are classic spam.",
            recommendation="Add a text/plain part, and an HTML part if you want formatting.",
        )  # fmt: skip
        return
    if html and not text:
        yield F(
            "mime.no_text_part", S.MAJOR, "The message is HTML only: there is no text/plain part",
            detail="Spam filters (SpamAssassin's MIME_HTML_ONLY) penalise HTML-only mail, and some "
            "clients can only show text.",
            recommendation="Send a multipart/alternative message with a text/plain version "
            "of the content first and the HTML version last.",
        )  # fmt: skip
    visible = ctx.visible_text
    if visible and len(visible) < 10 and not attachments:
        yield F(
            "content.text_too_short", S.MAJOR, f"The body has {len(visible)} visible characters",
            recommendation="Write a real message: spam filters distrust almost empty bodies.",
        )  # fmt: skip


@check("mime.alternatives", category=CAT, description="Text and HTML versions tell the same thing")
def alternatives(ctx: MailContext) -> Iterator[F]:
    """The text and HTML versions of the body tell the same thing, in the right order."""
    text, html = ctx.text.strip(), ctx.html.strip()
    if not text or not html:
        return
    words_text = {w.lower() for w in _WORD.findall(text)}
    words_html = ctx.html_doc.words
    if len(words_text) >= 5 and len(words_html) >= 5:
        similarity = len(words_text & words_html) / len(words_text | words_html)
        if similarity < 0.3:
            yield F(
                "mime.alternative_mismatch", S.MAJOR,
                "The text and HTML versions say different things",
                detail=f"Only {similarity:.0%} of the words are shared. Showing one thing to "
                "filters and another to readers is a known spam technique.",
                recommendation="Generate the text version from the HTML (same content and links).",
            )  # fmt: skip
        elif similarity < 0.6:
            yield F(
                "mime.alternative_diverges", S.MINOR,
                "The text and HTML versions differ noticeably",
                detail=f"{similarity:.0%} of the words are shared.",
                recommendation="Keep the text version equivalent to the HTML version.",
            )  # fmt: skip
    kinds = [p.get_content_type() for p in _parts(ctx.msg) if not p.is_multipart()]
    if (
        "text/html" in kinds
        and "text/plain" in kinds
        and kinds.index("text/html") < kinds.index("text/plain")
    ):
        yield F(
            "mime.alternative_order", S.MINOR, "The HTML part comes before the text part",
            detail="In multipart/alternative the last part is the preferred one: clients would "
            "show the plain text.",
            recommendation="Put text/plain first and text/html last.",
        )  # fmt: skip


@check("mime.structure", category=CAT, description="Well-formedness of the MIME structure")
def structure(ctx: MailContext) -> Iterator[F]:
    """Well-formedness of the MIME structure."""
    defects: dict[str, int] = {}
    for part in _parts(ctx.msg):
        for defect in part.defects:
            name = type(defect).__name__.removesuffix("Defect")
            defects[name] = defects.get(name, 0) + 1
    if defects:
        yield F(
            "mime.defect", S.MAJOR, "The MIME structure is malformed",
            detail=", ".join(f"{name} (x{n})" for name, n in sorted(defects.items())),
            recommendation="Build the message with a MIME library, not by hand.",
        )  # fmt: skip
    if _depth(ctx.msg) > 5:
        yield F(
            "mime.too_deep", S.MINOR, f"The MIME tree is {_depth(ctx.msg)} levels deep",
            recommendation="Flatten it: mixed > alternative is enough.",
        )  # fmt: skip
    long_lines = [line for line in re.split(rb"\r?\n", ctx.body_bytes) if len(line) > 998]
    if long_lines:
        yield F(
            "mime.line_too_long", S.MAJOR, f"{len(long_lines)} body line(s) exceed 998 characters",
            detail="SMTP limits lines to 998 characters; relays may cut or reject the message.",
            recommendation="Encode the body as quoted-printable or base64, which wrap lines.",
        )  # fmt: skip


@check("mime.encoding", category=CAT, description="Charsets and transfer encodings of text parts")
def encodings(ctx: MailContext) -> Iterator[F]:
    """Charsets and transfer encodings of the text parts."""
    for part in _parts(ctx.msg):
        if part.is_multipart() or part.get_content_maintype() != "text":
            continue
        kind = part.get_content_type()
        raw_payload = part.get_payload(decode=False)
        raw_text = raw_payload if isinstance(raw_payload, str) else ""
        has_8bit = any(ord(c) > 127 for c in raw_text)
        cte = str(part.get("Content-Transfer-Encoding", "")).strip().lower()
        charset = part.get_content_charset()
        if has_8bit and cte in ("", "7bit"):
            yield F(
                "mime.encoding.7bit_8bit", S.MAJOR, f"The {kind} part is 8-bit but declared 7-bit",
                detail="Relays that are not 8-bit clean corrupt such parts.",
                recommendation="Use quoted-printable or base64 (or declare 8bit and negotiate it).",
                location=kind,
            )  # fmt: skip
        data = part.get_payload(decode=True)
        if not isinstance(data, bytes):  # pragma: no cover - text parts always decode to bytes
            continue
        non_ascii = any(b > 127 for b in data)
        if charset is None:
            if non_ascii:
                yield F(
                    "mime.charset.missing", S.MAJOR,
                    f"The {kind} part has non-ASCII text but no charset",
                    recommendation="Declare the charset: Content-Type: text/plain; charset=utf-8.",
                    location=kind,
                )  # fmt: skip
            continue
        try:
            codecs.lookup(charset)
        except LookupError:
            yield F(
                "mime.charset.unknown", S.MAJOR, f"The {kind} part has unknown charset {charset!r}",
                recommendation="Use charset=utf-8.", location=kind,
            )  # fmt: skip
            continue
        try:
            data.decode(charset)
        except (UnicodeDecodeError, LookupError):
            yield F(
                "mime.charset.mismatch", S.MAJOR,
                f"The {kind} part is not valid {charset}",
                detail="The bytes cannot be decoded with the declared charset: accents will be "
                "garbled and filters flag the mismatch.",
                recommendation="Encode the content with the charset you declare (utf-8).",
                location=kind,
            )  # fmt: skip
            continue
        if cte == "base64" and data and not non_ascii and len(data) > 0:
            yield F(
                "mime.encoding.base64_text", S.MINOR,
                f"The {kind} part is plain ASCII encoded in base64",
                detail="Base64 hides the text from simple filters, which is a spam habit.",
                recommendation="Use 7bit or quoted-printable for text that is mostly ASCII.",
                location=kind,
            )  # fmt: skip
