"""Builders of messages for the quality tests."""

from __future__ import annotations

import base64
import hashlib
from email import policy
from email.message import EmailMessage

from poubelmail.quality import analyze
from poubelmail.quality.checks.auth import canonicalize_body

NOW = 1796731800  # Tue, 08 Dec 2026 12:10:00 UTC
DOMAIN = "shop-example.io"
BODY = (
    "Hello Alice,\n\nYour order 1234 has shipped and will arrive on Friday. "
    "You can follow the parcel from your account page at any time.\n\nThanks,\nThe shop team\n"
)
HTML = (
    "<!DOCTYPE html><html><head><title>Order shipped</title></head><body>"
    "<p>Hello Alice,</p><p>Your order 1234 has shipped and will arrive on Friday. "
    "You can follow the parcel from your account page at any time.</p>"
    "<p>Thanks,<br>The shop team</p></body></html>"
)


def make(
    *,
    html: str | None = None,
    body: str | None = BODY,
    drop: tuple[str, ...] = (),
    headers: dict[str, str] | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
) -> EmailMessage:
    """A clean transactional message; ``drop`` removes headers, ``headers`` sets/overrides."""
    msg = EmailMessage(policy=policy.SMTP)
    defaults = {
        "From": f"Shop <orders@{DOMAIN}>",
        "To": "Alice <alice@example.net>",
        "Subject": "Your order 1234 has shipped",
        "Date": "Tue, 08 Dec 2026 13:09:00 +0100",
        "Message-ID": f"<abc123@{DOMAIN}>",
    }
    defaults.update(headers or {})
    for name, value in defaults.items():
        if name not in drop:
            msg[name] = value
    if body is not None:
        msg.set_content(body)
        if html:
            msg.add_alternative(html, subtype="html")
    elif html:
        msg.set_content(html, subtype="html")
    for filename, data, mime in attachments or []:
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return msg


def to_bytes(msg: EmailMessage) -> bytes:
    return msg.as_bytes()


def dkim_signed(
    raw: bytes,
    *,
    domain: str = DOMAIN,
    selector: str = "s1",
    headers: str = "from:to:subject:date:message-id:mime-version",
    extra: str = "",
    canonicalization: str = "relaxed/relaxed",
    algorithm: str = "rsa-sha256",
    corrupt_body_hash: bool = False,
) -> bytes:
    """Prepend a DKIM-Signature whose body hash is right (the signature value is fake)."""
    head, _, body = raw.partition(b"\r\n\r\n")
    digest = hashlib.sha256(canonicalize_body(body, canonicalization.split("/")[1])).digest()
    bh = base64.b64encode(digest).decode()
    if corrupt_body_hash:
        bh = "A" + bh[1:]
    signature = (
        f"DKIM-Signature: v=1; a={algorithm}; c={canonicalization}; d={domain}; s={selector};\r\n"
        f" h={headers}; bh={bh};\r\n b=ZmFrZXNpZ25hdHVyZQ=={extra}"
    )
    return signature.encode() + b"\r\n" + head + b"\r\n\r\n" + body


def clean_raw(**kwargs) -> bytes:
    return dkim_signed(to_bytes(make(**kwargs)))


def run(raw: bytes, **kwargs):
    kwargs.setdefault("mail_from", f"bounce@{DOMAIN}")
    kwargs.setdefault("rcpt_tos", ["alice@example.net"])
    kwargs.setdefault("now", NOW)
    return analyze(raw, **kwargs)


def codes(report, provider: str | None = None) -> set[str]:
    card = report.providers[provider] if provider else report.overall
    return {f.code for f in card.findings}


def severity_of(report, code: str, provider: str | None = None) -> str:
    card = report.providers[provider] if provider else report.overall
    return next(f.severity.label for f in card.findings if f.code == code)
