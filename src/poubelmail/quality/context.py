"""The :class:`MailContext` handed to every check: the message and what is derived from it."""

from __future__ import annotations

import email
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses
from functools import cached_property

from poubelmail.address import SyntaxProblem, check_path
from poubelmail.mailparse import ParsedMessage, parse_message
from poubelmail.quality.dns import Resolver
from poubelmail.quality.html_doc import HtmlDocument, parse_html

MAIL_TYPES = ("auto", "transactional", "bulk")

_RECEIVED_RE = re.compile(
    r"^from (?P<helo>\S+) \(\[(?P<ip>[^\]]*)\]\) by (?P<by>\S+) with (?P<proto>\S+);"
)
_UNSUBSCRIBE_WORDS = re.compile(
    r"unsubscribe|opt[- ]?out|manage (?:your )?(?:email )?(?:preferences|subscription)"
    r"|d[ée]sabonn|d[ée]sinscri|se d[ée]sabonner|g[ée]rer (?:vos|mes) pr[ée]f[ée]rences",
    re.IGNORECASE,
)
_SURROGATE_OR_8BIT = re.compile(r"[\udc80-\udcff\u0080-\U0010ffff]")


@dataclass(frozen=True)
class HeaderLine:
    """One header of the message, as written in the message."""

    name: str
    #: The value as written (folded lines are unfolded, encoded words are not decoded).
    raw: str
    #: The value with the RFC 2047 encoded words decoded.
    value: str

    @property
    def has_8bit(self) -> bool:
        return bool(_SURROGATE_OR_8BIT.search(self.raw))


@dataclass(frozen=True)
class Hop:
    """What the topmost ``Received`` header (written by poubelmail) says about the sender."""

    helo: str
    ip: str
    protocol: str


@dataclass(frozen=True)
class MailAddress:
    display_name: str
    address: str

    @property
    def local(self) -> str:
        return self.address.rpartition("@")[0]

    @property
    def domain(self) -> str:
        return self.address.rpartition("@")[2].lower()

    @property
    def valid(self) -> bool:
        try:
            check_path(self.address, smtputf8=True)
        except SyntaxProblem:
            return False
        return "@" in self.address


def domains_aligned(first: str, second: str) -> bool:
    """Relaxed DMARC alignment: the same domain, or one is a sub-domain of the other."""
    first, second = first.lower().strip("."), second.lower().strip(".")
    if not first or not second:
        return False
    return first == second or first.endswith("." + second) or second.endswith("." + first)


def parse_addresses(value: str) -> list[MailAddress]:
    return [MailAddress(name, addr) for name, addr in getaddresses([value]) if name or addr]


class MailContext:
    """A message, its envelope and the options of the analysis.

    Everything derived from the message is computed lazily and cached, so that the checks
    can share the work. The message is analysed exactly as it was received: the ``Return-Path``
    and ``Received`` headers added by poubelmail count as the delivery headers they are.
    """

    def __init__(
        self,
        raw: bytes,
        *,
        mail_from: str = "",
        rcpt_tos: Iterable[str] = (),
        received_at: float | None = None,
        mail_type: str = "auto",
        dns: Resolver | None = None,
        now: float | None = None,
    ) -> None:
        if mail_type not in MAIL_TYPES:
            raise ValueError(f"mail_type must be one of {', '.join(MAIL_TYPES)}")
        self.raw = raw
        self.mail_from = mail_from
        self.rcpt_tos = list(rcpt_tos)
        self.now = time.time() if now is None else now
        self.received_at = received_at
        self.requested_mail_type = mail_type
        self.dns = dns

    # ------------------------------------------------------------------ the message

    @cached_property
    def msg(self) -> EmailMessage:
        message = email.message_from_bytes(self.raw, policy=policy.default)
        assert isinstance(message, EmailMessage)
        return message

    @cached_property
    def parsed(self) -> ParsedMessage:
        return parse_message(self.raw)

    @cached_property
    def header_bytes(self) -> bytes:
        """The header section as received (without the blank line)."""
        match = re.search(rb"\r?\n\r?\n", self.raw)
        return self.raw[: match.start()] if match else self.raw

    @cached_property
    def body_bytes(self) -> bytes:
        match = re.search(rb"\r?\n\r?\n", self.raw)
        return self.raw[match.end() :] if match else b""

    @cached_property
    def headers(self) -> list[HeaderLine]:
        lines: list[HeaderLine] = []
        decoded = self.parsed.headers
        for index, (name, raw_value) in enumerate(self.msg.raw_items()):
            raw = re.sub(r"\r?\n[ \t]+", " ", str(raw_value)).strip()
            value = decoded[index][1] if index < len(decoded) else raw
            lines.append(HeaderLine(name, raw, str(value).strip()))
        return lines

    def header_lines(self, name: str) -> list[HeaderLine]:
        return [h for h in self.headers if h.name.lower() == name.lower()]

    def header_values(self, name: str) -> list[str]:
        return [h.value for h in self.header_lines(name)]

    def header(self, name: str) -> str | None:
        """The (decoded) value of the first header called ``name``."""
        lines = self.header_lines(name)
        return lines[0].value if lines else None

    @cached_property
    def hop(self) -> Hop | None:
        for line in self.headers:
            if line.name.lower() == "received":
                match = _RECEIVED_RE.match(line.raw)
                return Hop(match["helo"], match["ip"], match["proto"]) if match else None
        return None

    # ------------------------------------------------------------------ addresses

    @cached_property
    def from_addresses(self) -> list[MailAddress]:
        return [a for v in self.header_values("From") for a in parse_addresses(v)]

    @property
    def from_address(self) -> MailAddress | None:
        return self.from_addresses[0] if self.from_addresses else None

    @property
    def from_domain(self) -> str:
        address = self.from_address
        return address.domain if address else ""

    @property
    def envelope_domain(self) -> str:
        return self.mail_from.rpartition("@")[2].strip("<> ").lower() if self.mail_from else ""

    @cached_property
    def recipient_domains(self) -> list[str]:
        domains = [a.rpartition("@")[2].strip("<> ").lower() for a in self.rcpt_tos if "@" in a]
        for header in ("To", "Cc"):
            for value in self.header_values(header):
                domains.extend(a.domain for a in parse_addresses(value) if a.domain)
        return list(dict.fromkeys(d for d in domains if d))

    # ------------------------------------------------------------------ bodies

    @property
    def text(self) -> str:
        return self.parsed.text

    @property
    def html(self) -> str:
        return self.parsed.html

    @cached_property
    def html_doc(self) -> HtmlDocument:
        return parse_html(self.html)

    @cached_property
    def visible_text(self) -> str:
        """What the reader sees: the text part, or the text of the HTML part."""
        return self.text.strip() or self.html_doc.visible_text

    # ------------------------------------------------------------------ bulk or transactional

    @cached_property
    def bulk_signals(self) -> list[str]:
        """The reasons why the message looks like a bulk or marketing message."""
        signals: list[str] = []
        if self.header("List-Id"):
            signals.append("it has a List-Id header")
        if self.header("List-Unsubscribe"):
            signals.append("it has a List-Unsubscribe header")
        if (self.header("Precedence") or "").strip().lower() in ("bulk", "list", "junk"):
            signals.append("its Precedence is bulk")
        if _UNSUBSCRIBE_WORDS.search(self.text) or any(
            _UNSUBSCRIBE_WORDS.search(f"{link.href} {link.text}") for link in self.html_doc.links
        ):
            signals.append("its body mentions an unsubscribe link")
        return signals

    @cached_property
    def mail_type(self) -> str:
        if self.requested_mail_type != "auto":
            return self.requested_mail_type
        return "bulk" if self.bulk_signals else "transactional"

    @property
    def is_bulk(self) -> bool:
        return self.mail_type == "bulk"
