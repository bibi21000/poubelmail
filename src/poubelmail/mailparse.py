"""Helpers to turn raw RFC 5322 messages into the structures exposed by the API."""

from __future__ import annotations

import email
import html
import mimetypes
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage

#: Box used for the envelope records of messages sent with the null sender ``<>``.
NULL_SENDER_BOX = "mailer-daemon"

_TAG_RE = re.compile(r"<[^>]+>")
_BLOCK_RE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_SPACE_RE = re.compile(r"\s+")


def box_name(address: str) -> str:
    """Return the mailbox name of an address: its lower-cased local part.

    Like Mailinator, the domain is ignored, so ``Alice@a.com`` and ``alice@b.org``
    share the mailbox ``alice``.
    """
    address = address.strip().strip("<>").strip()
    local = address.rpartition("@")[0] if "@" in address else address
    local = local.strip().strip('"').lower()
    return local or NULL_SENDER_BOX


def strip_html(markup: str) -> str:
    """Return the visible text of an HTML fragment (good enough for searching)."""
    text = _BLOCK_RE.sub(" ", markup)
    text = _TAG_RE.sub(" ", text)
    return _SPACE_RE.sub(" ", html.unescape(text)).strip()


@dataclass
class AttachmentData:
    """An attachment found in a message."""

    index: int
    filename: str
    content_type: str
    data: bytes

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass
class ParsedMessage:
    """The interesting parts of a raw message."""

    subject: str = ""
    from_header: str = ""
    to_header: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    text: str = ""
    html: str = ""
    attachments: list[AttachmentData] = field(default_factory=list)

    @property
    def search_text(self) -> str:
        """Lower-cased text used by the full-text search."""
        body = self.text or strip_html(self.html)
        parts = [self.subject, self.from_header, self.to_header, body]
        return "\n".join(parts).lower()


def _header_value(msg: EmailMessage, name: str, raw_value: str) -> str:
    try:
        return str(msg.policy.header_fetch_parse(name, raw_value))
    except Exception:  # malformed headers must never break the server
        return _SPACE_RE.sub(" ", raw_value).strip()


def _body(msg: EmailMessage, kind: str) -> str:
    part = msg.get_body(preferencelist=(kind,))
    if part is None:
        return ""
    try:
        return str(part.get_content())
    except Exception:  # unknown charset, broken encoding...
        payload = part.get_payload(decode=True)
        return payload.decode("utf-8", "replace") if isinstance(payload, bytes) else ""


def _attachments(msg: EmailMessage) -> list[AttachmentData]:
    result: list[AttachmentData] = []
    for index, part in enumerate(msg.iter_attachments()):
        content_type = part.get_content_type()
        data = part.get_payload(decode=True)
        if not isinstance(data, bytes):  # e.g. message/rfc822
            try:
                data = part.as_bytes()
            except Exception:
                data = b""
        filename = part.get_filename()
        if not filename:
            filename = f"attachment-{index}{mimetypes.guess_extension(content_type) or ''}"
        result.append(AttachmentData(index, str(filename), content_type, data))
    return result


def parse_message(raw: bytes) -> ParsedMessage:
    """Parse a raw message. Never raises: broken messages yield partial results."""
    msg = email.message_from_bytes(raw, policy=policy.default)
    assert isinstance(msg, EmailMessage)
    parsed = ParsedMessage()
    for name, raw_value in msg.raw_items():
        parsed.headers.append((name, _header_value(msg, name, raw_value)))
    values = {name.lower(): value for name, value in reversed(parsed.headers)}
    parsed.subject = values.get("subject", "")
    parsed.from_header = values.get("from", "")
    parsed.to_header = values.get("to", "")
    try:
        parsed.text = _body(msg, "plain")
        parsed.html = _body(msg, "html")
        parsed.attachments = _attachments(msg)
    except Exception:  # pragma: no cover - defensive, mostly for exotic MIME structures
        pass
    return parsed
