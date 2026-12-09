"""Checks of the message headers: presence, syntax, consistency and format."""

from __future__ import annotations

import re
from collections.abc import Iterator
from email.utils import parsedate_tz

from poubelmail.address import SyntaxProblem, check_path
from poubelmail.quality.checks._common import (
    FREEMAIL_DOMAINS,
    RESERVED_DOMAINS,
    RESERVED_TLDS,
    is_ip,
    spam_phrases_in,
)
from poubelmail.quality.context import MailContext, parse_addresses
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "headers"

#: Headers that may appear only once (RFC 5322 section 3.6, RFC 2045).
SINGLETONS = (
    "From",
    "To",
    "Cc",
    "Bcc",
    "Reply-To",
    "Sender",
    "Subject",
    "Date",
    "Message-ID",
    "In-Reply-To",
    "References",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
)
_MESSAGE_ID = re.compile(r"^<[^<>@\s]+@[^<>@\s]+>$")
_NO_REPLY = re.compile(
    r"^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply|donotreply|ne[-_.]?pas[-_.]?repondre)", re.IGNORECASE
)
_EMOJI = re.compile("[\U0001f300-\U0001faff☀-➿]")
_FAKE_REPLY = re.compile(r"^\s*(?:re|fwd?|tr|réf)\s*:", re.IGNORECASE)


def _is_reserved_domain(domain: str) -> bool:
    domain = domain.lower().strip(".")
    if is_ip(domain.strip("[]")):
        return True
    if "." not in domain:
        return True
    return domain in RESERVED_DOMAINS or domain.rpartition(".")[2] in RESERVED_TLDS


@check("headers.required", category=CAT, description="Presence of the mandatory headers")
def required_headers(ctx: MailContext) -> Iterator[F]:
    """Presence of the mandatory headers."""
    if not ctx.header_lines("From"):
        yield F(
            "headers.from.missing", S.CRITICAL, "The From header is missing",
            recommendation="Add a From header with the address the message is sent from.",
            location="From",
        )  # fmt: skip
    if not ctx.header_lines("Date"):
        yield F(
            "headers.date.missing", S.MAJOR, "The Date header is missing",
            recommendation="Add a Date header (RFC 5322 format, with a time zone).",
            location="Date",
        )  # fmt: skip
    if not ctx.header_lines("Message-ID"):
        yield F(
            "headers.message_id.missing", S.MAJOR, "The Message-ID header is missing",
            recommendation="Add a unique Message-ID such as <unique@your-domain>.",
            location="Message-ID",
        )  # fmt: skip
    if not ctx.header_lines("Subject"):
        yield F(
            "headers.subject.missing", S.MAJOR, "The Subject header is missing",
            recommendation="Add a short, descriptive Subject.",
            location="Subject",
        )  # fmt: skip
    if not ctx.header_lines("To") and not ctx.header_lines("Cc"):
        yield F(
            "headers.to.missing", S.MINOR, "The message has no To (or Cc) header",
            detail="All the recipients are hidden: spam filters notice mail sent only in Bcc.",
            recommendation="Name at least one recipient in the To header.",
            location="To",
        )  # fmt: skip
    if not ctx.header_lines("MIME-Version"):
        if ctx.header_lines("Content-Type") or ctx.header_lines("Content-Transfer-Encoding"):
            yield F(
                "headers.mime_version.missing", S.MAJOR,
                "MIME headers are used without a MIME-Version header",
                detail="Content-Type is ignored by strict parsers when MIME-Version is absent.",
                recommendation="Add 'MIME-Version: 1.0'.",
                location="MIME-Version",
            )  # fmt: skip
        else:
            yield F(
                "headers.mime_version.missing", S.MINOR, "The MIME-Version header is missing",
                detail="The message has no MIME headers at all (legacy plain-text format).",
                recommendation="Send MIME messages: add 'MIME-Version: 1.0' and a Content-Type "
                "with a charset.",
                location="MIME-Version",
            )  # fmt: skip


@check("headers.duplicates", category=CAT, description="Headers that must appear only once")
def duplicated_headers(ctx: MailContext) -> Iterator[F]:
    """Headers that must appear only once."""
    for name in SINGLETONS:
        count = len(ctx.header_lines(name))
        if count > 1:
            slug = name.lower().replace("-", "_")
            yield F(
                f"headers.duplicate.{slug}",
                S.CRITICAL if name == "From" else S.MAJOR,
                f"The {name} header appears {count} times",
                detail="RFC 5322 allows a single instance; strict receivers reject the message "
                "and spammers use duplicates to confuse filters.",
                recommendation=f"Keep one {name} header.",
                location=name,
            )


@check("headers.from", category=CAT, description="Validity and reputation of the From header")
def from_header(ctx: MailContext) -> Iterator[F]:
    """Validity and reputation of the From header."""
    addresses = ctx.from_addresses
    if not addresses:
        return
    first = addresses[0]
    if not first.valid:
        yield F(
            "headers.from.invalid", S.CRITICAL, f"The From address is not valid: {first.address!r}",
            recommendation="Use a valid address: local-part@domain.",
            location="From",
        )  # fmt: skip
        return
    if len(addresses) > 1 and not ctx.header_lines("Sender"):
        yield F(
            "headers.from.multiple_addresses", S.MAJOR,
            f"The From header has {len(addresses)} addresses",
            detail="Several authors need a Sender header, and Gmail wants a single address.",
            recommendation="Use a single From address (put the others in Reply-To or Cc).",
            location="From",
        )  # fmt: skip
    if not first.display_name:
        yield F(
            "headers.from.no_display_name", S.MINOR, "The From address has no display name",
            detail="Messages from a bare address look automated and are less trusted.",
            recommendation='Use a display name: From: "Your Company" <address>.',
            location="From",
        )  # fmt: skip
    else:
        embedded = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", first.display_name)
        if embedded and embedded.group(0).lower() != first.address.lower():
            yield F(
                "headers.from.display_name_address", S.MAJOR,
                "The display name contains a different e-mail address",
                detail=f"{first.display_name!r} shows {embedded.group(0)!r} but the message "
                f"comes from {first.address!r}: a classic spoofing pattern.",
                recommendation="Do not put an address in the display name.",
                location="From",
            )  # fmt: skip
    if _is_reserved_domain(first.domain):
        yield F(
            "headers.from.reserved_domain", S.MAJOR,
            f"The From domain {first.domain!r} is not a public domain",
            detail="Reserved, documentation and private domains cannot pass SPF, DKIM or DMARC.",
            recommendation="Send from a domain you own, with SPF, DKIM and DMARC configured.",
            location="From",
        )  # fmt: skip
    elif first.domain in FREEMAIL_DOMAINS:
        yield F(
            "headers.from.freemail_domain", S.MAJOR,
            f"The From address is a {first.domain} mailbox",
            detail="Free-mail providers publish strict DMARC policies: a message sent from "
            "another server with such a From address is rejected or sent to the spam folder.",
            recommendation="Send from your own domain, and keep the free-mail address in Reply-To.",
            location="From",
        )  # fmt: skip
    if _NO_REPLY.match(first.local):
        yield F(
            "headers.from.no_reply", S.MINOR, f"The sender is a no-reply address ({first.address})",
            detail="Large providers prefer senders that accept replies.",
            recommendation="Use a monitored sender address, or at least a Reply-To that works.",
            location="From",
        )  # fmt: skip


@check("headers.reply_to", category=CAT, description="Validity of the Reply-To header")
def reply_to_header(ctx: MailContext) -> Iterator[F]:
    """Validity of the Reply-To header."""
    for value in ctx.header_values("Reply-To"):
        for address in parse_addresses(value):
            if not address.valid:
                yield F(
                    "headers.reply_to.invalid", S.MAJOR,
                    f"The Reply-To address is not valid: {address.address!r}",
                    recommendation="Use a valid, working Reply-To address.",
                    location="Reply-To",
                )  # fmt: skip
                return


@check("headers.date", category=CAT, description="Validity of the Date header")
def date_header(ctx: MailContext) -> Iterator[F]:
    """Validity of the Date header."""
    value = ctx.header("Date")
    if value is None:
        return
    parsed = parsedate_tz(value)
    if parsed is None:
        yield F(
            "headers.date.invalid", S.MAJOR, f"The Date header cannot be parsed: {value!r}",
            recommendation="Use the RFC 5322 format: 'Tue, 08 Dec 2026 13:09:00 +0100'.",
            location="Date",
        )  # fmt: skip
        return
    import calendar

    offset = parsed[9]
    stamp = calendar.timegm(parsed[:9]) - (offset or 0)
    if offset is None or re.search(r"-0000\s*$", value):
        yield F(
            "headers.date.no_timezone", S.MINOR, "The Date header has no usable time zone",
            detail=f"{value!r} gives no time zone (or -0000).",
            recommendation="Write the time zone as a numeric offset such as +0100 or +0000.",
            location="Date",
        )  # fmt: skip
    reference = ctx.received_at if ctx.received_at is not None else ctx.now
    skew = stamp - reference
    if skew > 3600:
        yield F(
            "headers.date.future", S.MAJOR,
            f"The Date is {skew / 3600:.1f} hours in the future",
            recommendation="Fix the clock of the sending machine, or use the real sending time.",
            location="Date",
        )  # fmt: skip
    elif skew < -2 * 86400:
        yield F(
            "headers.date.old", S.MINOR, f"The Date is {-skew / 86400:.0f} days old",
            detail="Old dates look like replayed or queued bulk mail.",
            recommendation="Generate the Date when the message is sent.",
            location="Date",
        )  # fmt: skip


@check("headers.message_id", category=CAT, description="Format of the Message-ID header")
def message_id_header(ctx: MailContext) -> Iterator[F]:
    """Format of the Message-ID header."""
    value = ctx.header("Message-ID")
    if value is None:
        return
    value = value.strip()
    if not _MESSAGE_ID.match(value):
        yield F(
            "headers.message_id.invalid", S.MAJOR, f"The Message-ID is malformed: {value!r}",
            recommendation="Use <unique-part@domain>, with angle brackets and a single '@'.",
            location="Message-ID",
        )  # fmt: skip
        return
    domain = value.strip("<>").rpartition("@")[2]
    if _is_reserved_domain(domain):
        yield F(
            "headers.message_id.bad_domain", S.MAJOR,
            f"The Message-ID domain {domain!r} is not a public domain",
            detail="It leaks an internal host name, which spam filters weigh.",
            recommendation="Build Message-IDs with your sending domain (or the FQDN of the host).",
            location="Message-ID",
        )  # fmt: skip


# "Subject:  two spaces", "Subject:\ttab" or trailing spaces, as written in the raw header
_SUBJECT_PADDING = re.compile(rb"^subject:(?:[ \t]{2,}|\t)\S|^subject:.*\S[ \t]+\r?$", re.I | re.M)


@check("headers.subject", category=CAT, description="Content of the Subject header")
def subject_header(ctx: MailContext) -> Iterator[F]:
    """Content of the Subject header."""
    if not ctx.header_lines("Subject"):
        return
    subject = ctx.header("Subject") or ""
    if not subject.strip():
        yield F(
            "headers.subject.empty", S.MAJOR, "The Subject is empty",
            recommendation="Give the message a short, descriptive subject.",
            location="Subject",
        )  # fmt: skip
        return
    if len(subject) > 100:
        yield F(
            "headers.subject.too_long", S.MINOR, f"The Subject is {len(subject)} characters long",
            detail="Mail clients truncate long subjects, and long subjects are a spam signal.",
            recommendation="Keep the subject under about 60 characters.",
            location="Subject",
        )  # fmt: skip
    letters = [c for c in subject if c.isalpha()]
    if len(letters) >= 8 and sum(c.isupper() for c in letters) / len(letters) > 0.7:
        yield F(
            "headers.subject.all_caps", S.MINOR, "The Subject is mostly in capital letters",
            recommendation="Write the subject in normal case.",
            location="Subject",
        )  # fmt: skip
    if re.search(r"[!?$€£]{2,}|!{1}.*!{1}.*!", subject):
        yield F(
            "headers.subject.punctuation", S.MINOR,
            "The Subject has excessive punctuation or currency symbols",
            recommendation="Remove repeated '!', '?' and currency symbols.",
            location="Subject",
        )  # fmt: skip
    if len(_EMOJI.findall(subject)) > 2:
        yield F(
            "headers.subject.emoji", S.MINOR, "The Subject has many emoji",
            recommendation="Use at most one or two emoji in a subject.",
            location="Subject",
        )  # fmt: skip
    if _SUBJECT_PADDING.search(ctx.raw.partition(b"\r\n\r\n")[0].partition(b"\n\n")[0]):
        yield F(
            "headers.subject.whitespace", S.MINOR, "The Subject starts or ends with spaces",
            recommendation="Trim the subject.",
            location="Subject",
        )  # fmt: skip
    phrases = spam_phrases_in(subject)
    if phrases:
        yield F(
            "headers.subject.spam_words", S.MAJOR if len(phrases) > 1 else S.MINOR,
            "The Subject contains words that spam filters watch",
            detail=", ".join(repr(p) for p in phrases),
            recommendation="Reword the subject without these expressions.",
            location="Subject",
        )  # fmt: skip
    if _FAKE_REPLY.match(subject) and not (
        ctx.header_lines("In-Reply-To") or ctx.header_lines("References")
    ):
        yield F(
            "headers.subject.fake_reply", S.MAJOR,
            "The Subject starts with 'Re:' or 'Fwd:' but the message is not a reply",
            detail="Faking a conversation is a well-known spam trick.",
            recommendation="Remove the prefix, or set In-Reply-To and References.",
            location="Subject",
        )  # fmt: skip


@check("headers.format", category=CAT, description="Low-level format of the header section")
def header_format(ctx: MailContext) -> Iterator[F]:
    """Low-level format of the header section."""
    block = ctx.header_bytes
    if re.search(rb"(?<!\r)\n|\r(?!\n)", block):
        yield F(
            "headers.bare_newline", S.MAJOR, "The message uses bare LF or CR line endings",
            detail="SMTP requires CRLF; receivers that fix 'SMTP smuggling' reject bare newlines.",
            recommendation="Send CRLF line endings (smtplib and most libraries do this for you).",
        )  # fmt: skip
    long_lines = [line for line in re.split(rb"\r?\n", block) if len(line) > 998]
    if long_lines:
        yield F(
            "headers.line_too_long", S.MAJOR,
            f"{len(long_lines)} header line(s) exceed 998 characters",
            recommendation="Fold long headers (RFC 5322 section 2.2.3).",
        )  # fmt: skip
    eight_bit = [h.name for h in ctx.headers if h.has_8bit]
    if eight_bit:
        yield F(
            "headers.unencoded_8bit", S.MAJOR,
            "Non-ASCII characters in headers without RFC 2047 encoding",
            detail="Headers: " + ", ".join(dict.fromkeys(eight_bit)),
            recommendation="Encode non-ASCII header text as =?UTF-8?B?...?= encoded words.",
        )  # fmt: skip
    if len(block) > 10 * 1024:
        yield F(
            "headers.too_large", S.MINOR, f"The headers are {len(block)} bytes long",
            detail="Google asks senders to avoid excessively large headers.",
            recommendation="Remove useless headers (long Received chains, X- debugging headers).",
        )  # fmt: skip


@check(
    "headers.transport",
    category=CAT,
    section="external",
    description="What the delivery headers reveal",
)
def transport(ctx: MailContext) -> Iterator[F]:
    """What the Received header added by poubelmail reveals about the sender."""
    hop = ctx.hop
    if hop is None:
        return
    helo = hop.helo.strip("[]")
    if is_ip(helo) or "." not in helo or helo.lower() in ("localhost", "localhost.localdomain"):
        yield F(
            "transport.helo_not_fqdn", S.MINOR,
            f"The SMTP client greeted with {hop.helo!r}, not a fully qualified host name",
            detail="Receivers compare the EHLO name with the connecting IP and its reverse DNS.",
            recommendation="Make the sending server say EHLO <fqdn>, a name that resolves to it.",
        )  # fmt: skip
    ip = hop.ip
    if ip and is_ip(ip):
        import ipaddress

        if not ipaddress.ip_address(ip).is_global:
            yield F(
                "transport.private_ip", S.INFO,
                f"The message came from a private address ({ip})",
                detail="Reverse DNS and IP reputation cannot be assessed on a local network.",
            )  # fmt: skip
    if not hop.protocol.upper().endswith(("ESMTPS", "ESMTPSA", "SMTPS")):
        yield F(
            "transport.no_tls", S.INFO, "The message was submitted without TLS",
            detail="Gmail, Yahoo and others require TLS between mail servers.",
            recommendation="Make sure your relay delivers over TLS (STARTTLS).",
        )  # fmt: skip


@check("headers.envelope", category=CAT, description="Envelope sender and recipients")
def envelope(ctx: MailContext) -> Iterator[F]:
    """Envelope sender and recipients."""
    if not ctx.mail_from:
        content_type = (ctx.header("Content-Type") or "").lower()
        if not (ctx.header("Auto-Submitted") or "report" in content_type):
            yield F(
                "envelope.null_sender", S.MAJOR, "The envelope sender is empty (MAIL FROM:<>)",
                detail="The null sender is reserved for bounces; other messages with it are "
                "treated as backscatter.",
                recommendation="Use a real envelope sender (Return-Path) on your own domain.",
            )  # fmt: skip
    else:
        try:
            check_path(ctx.mail_from.strip("<>"), smtputf8=True)
        except SyntaxProblem:
            yield F(
                "envelope.invalid_sender", S.MAJOR,
                f"The envelope sender is not a valid address: {ctx.mail_from!r}",
                recommendation="Use a valid envelope sender.",
            )  # fmt: skip
    if len(ctx.rcpt_tos) > 20:
        yield F(
            "envelope.many_recipients", S.MINOR,
            f"The message is addressed to {len(ctx.rcpt_tos)} recipients at once",
            detail="Recipients can see each other and bulk-looking messages are filtered harder.",
            recommendation="Send one message per recipient (or use a mailing-list service).",
        )  # fmt: skip
