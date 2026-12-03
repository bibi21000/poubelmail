"""Strict syntax checks of the arguments of the SMTP commands.

aiosmtpd parses addresses with the (very tolerant) e-mail header parser, which accepts things
that are not valid in SMTP: ``<not an address>``, ``<alice>``, ``<a..b@x.org>``, ``<a@x_y.org>``,
addresses without angle brackets, ... This module implements the grammar of RFC 5321 (section
4.1.2) and RFC 6531 (internationalized addresses) so that those commands are refused like a
real server does.

Every check raises :class:`AddressSyntaxError` or :class:`ParameterSyntaxError`; the message
says what is wrong and is sent back to the client.
"""

from __future__ import annotations

import ipaddress
import re
import string

MAX_LOCAL_PART = 64  # octets, RFC 5321 section 4.5.3.1.1
MAX_DOMAIN = 255  # octets, RFC 5321 section 4.5.3.1.2
MAX_LABEL = 63  # octets, RFC 1035
MAX_PATH = 256  # octets, brackets included, RFC 5321 section 4.5.3.1.3

_ATEXT = frozenset(string.ascii_letters + string.digits + "!#$%&'*+-/=?^_`{|}~")
_PARAMETER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*(?:=[\x21-\x3c\x3e-\x7e]+)?$")
_HOP = r"@(?:\[[^\]]*\]|[^,:@\s]+)"
_SOURCE_ROUTE = re.compile(rf"^({_HOP}(?:,{_HOP})*):(.*)$", re.DOTALL)


class SyntaxProblem(ValueError):
    """Base class of the syntax errors."""


class AddressSyntaxError(SyntaxProblem):
    """The address (path) of MAIL FROM or RCPT TO is not valid."""


class ParameterSyntaxError(SyntaxProblem):
    """The ESMTP parameters of MAIL FROM or RCPT TO are not valid."""


def _is_utf8_char(char: str) -> bool:
    return ord(char) > 127


def check_domain(domain: str, *, smtputf8: bool = False) -> None:
    """Check a domain name (``Domain``) or an address literal (``[1.2.3.4]``, ``[IPv6:...]``)."""
    if not domain:
        raise AddressSyntaxError("the domain is empty")
    if domain.startswith("["):
        if not domain.endswith("]"):
            raise AddressSyntaxError("the address literal is not closed with ']'")
        inner = domain[1:-1]
        try:
            if inner[:5].lower() == "ipv6:":
                ipaddress.IPv6Address(inner[5:])
            else:
                ipaddress.IPv4Address(inner)
        except ValueError:
            raise AddressSyntaxError(f"{domain} is not a valid IP address literal") from None
        return
    if len(domain.encode("utf-8")) > MAX_DOMAIN:
        raise AddressSyntaxError(f"the domain is longer than {MAX_DOMAIN} characters")
    for label in domain.split("."):
        if not label:
            raise AddressSyntaxError(
                "the domain has an empty label (leading, trailing or doubled dot)"
            )
        if len(label.encode("utf-8")) > MAX_LABEL:
            raise AddressSyntaxError(f"a domain label is longer than {MAX_LABEL} characters")
        if label[0] == "-" or label[-1] == "-":
            raise AddressSyntaxError("a domain label cannot start or end with '-'")
        for char in label:
            if _is_utf8_char(char):
                if not smtputf8:
                    raise AddressSyntaxError(
                        "non-ASCII characters in the domain need the SMTPUTF8 parameter"
                    )
                if not char.isalnum():
                    raise AddressSyntaxError(f"invalid character {char!r} in the domain")
            elif not (char.isalnum() or char == "-"):
                raise AddressSyntaxError(f"invalid character {char!r} in the domain")


def check_local_part(local: str, *, smtputf8: bool = False) -> None:
    """Check a local part: a dot-string (``a.b``) or a quoted string (``"a b"``)."""
    if not local:
        raise AddressSyntaxError("the local part is empty")
    if len(local.encode("utf-8")) > MAX_LOCAL_PART:
        raise AddressSyntaxError(f"the local part is longer than {MAX_LOCAL_PART} characters")
    if local.startswith('"'):
        index, size = 1, len(local)
        while index < size:
            char = local[index]
            if char == "\\":
                if index + 1 >= size or not 32 <= ord(local[index + 1]) <= 126:
                    raise AddressSyntaxError("invalid escape sequence in the quoted local part")
                index += 2
                continue
            if char == '"':
                if index != size - 1:
                    raise AddressSyntaxError("unexpected text after the quoted local part")
                return
            if not (32 <= ord(char) <= 126 or (_is_utf8_char(char) and smtputf8)):
                raise AddressSyntaxError(f"invalid character {char!r} in the quoted local part")
            index += 1
        raise AddressSyntaxError("the quoted local part is not closed")
    for atom in local.split("."):
        if not atom:
            raise AddressSyntaxError(
                "the local part has an empty element (leading, trailing or doubled dot)"
            )
        for char in atom:
            if char in _ATEXT:
                continue
            if _is_utf8_char(char):
                if smtputf8:
                    continue
                raise AddressSyntaxError(
                    "non-ASCII characters in the local part need the SMTPUTF8 parameter"
                )
            raise AddressSyntaxError(
                f"invalid character {char!r} in the local part (use a quoted string)"
            )


def _split_mailbox(mailbox: str) -> tuple[str, str]:
    if mailbox.startswith('"'):
        index = 1
        while index < len(mailbox):
            if mailbox[index] == "\\":
                index += 2
                continue
            if mailbox[index] == '"':
                break
            index += 1
        else:
            raise AddressSyntaxError("the quoted local part is not closed")
        at = index + 1
        if at >= len(mailbox) or mailbox[at] != "@":
            raise AddressSyntaxError("missing '@' after the quoted local part")
        return mailbox[:at], mailbox[at + 1 :]
    local, at, domain = mailbox.partition("@")
    if not at:
        raise AddressSyntaxError("the address has no '@' and no domain")
    return local, domain


def check_path(
    path: str, *, smtputf8: bool = False, allow_null: bool = False, allow_postmaster: bool = False
) -> None:
    """Check the content of ``<...>``: ``local@domain``, optionally preceded by a source route."""
    if len(path.encode("utf-8")) + 2 > MAX_PATH:
        raise AddressSyntaxError(f"the address is longer than {MAX_PATH} characters")
    if not path:
        if allow_null:
            return
        raise AddressSyntaxError("the address is empty")
    if path.startswith("@"):  # obsolete source route: "@a.org,@b.org:user@c.org"
        match = _SOURCE_ROUTE.match(path)
        if not match:
            raise AddressSyntaxError("invalid source route")
        for hop in match.group(1).split(","):
            check_domain(hop[1:], smtputf8=smtputf8)
        path = match.group(2)
    if allow_postmaster and path.lower() == "postmaster":
        return
    local, domain = _split_mailbox(path)
    check_local_part(local, smtputf8=smtputf8)
    check_domain(domain, smtputf8=smtputf8)


def split_path(rest: str) -> tuple[str, str]:
    """Split ``<path> params`` into the path (without the brackets) and the parameter text."""
    if not rest.startswith("<"):
        raise AddressSyntaxError("the address must be enclosed in angle brackets: <user@domain>")
    in_quote = False
    index, size = 1, len(rest)
    while index < size:
        char = rest[index]
        if in_quote:
            if char == "\\":
                index += 2
                continue
            if char == '"':
                in_quote = False
        elif char == '"':
            in_quote = True
        elif char == ">":
            return rest[1:index], rest[index + 1 :]
        index += 1
    raise AddressSyntaxError(
        "the quoted local part is not closed" if in_quote else "the address is not closed with '>'"
    )


def parse_parameters(text: str) -> list[str]:
    """Split and check the ESMTP parameters that follow the address (``SIZE=10 BODY=8BITMIME``)."""
    if not text:
        return []
    if not text.startswith(" "):
        raise ParameterSyntaxError("unexpected text after the address")
    tokens = text[1:].split(" ")
    seen: set[str] = set()
    for token in tokens:
        if not token:
            raise ParameterSyntaxError("parameters must be separated by a single space")
        if not _PARAMETER.match(token):
            raise ParameterSyntaxError(f"invalid parameter {token!r}")
        keyword = token.partition("=")[0].upper()
        if keyword in seen:
            raise ParameterSyntaxError(f"duplicate parameter {keyword}")
        seen.add(keyword)
    return tokens


def check_mail_from(rest: str) -> None:
    """Check what follows ``MAIL FROM:``: a reverse-path (``<>`` allowed) and its parameters."""
    path, text = split_path(rest)
    try:
        tokens = parse_parameters(text)
    except ParameterSyntaxError:
        # A misplaced character right after the closing bracket is an address problem.
        if text and not text.startswith(" "):
            raise AddressSyntaxError("unexpected text after the address") from None
        raise
    smtputf8 = any(token.upper() == "SMTPUTF8" for token in tokens)
    check_path(path, smtputf8=smtputf8, allow_null=True)


def check_rcpt_to(rest: str, *, smtputf8: bool = False) -> None:
    """Check what follows ``RCPT TO:``: a forward-path (``<Postmaster>`` allowed, no ``<>``)."""
    path, text = split_path(rest)
    try:
        parse_parameters(text)
    except ParameterSyntaxError:
        if text and not text.startswith(" "):
            raise AddressSyntaxError("unexpected text after the address") from None
        raise
    check_path(path, smtputf8=smtputf8, allow_postmaster=True)


def check_helo_argument(argument: str) -> None:
    """Check the argument of HELO / EHLO: one word (a name or an address literal)."""
    if len(argument.split()) != 1 or any(ord(char) < 33 or ord(char) == 127 for char in argument):
        raise SyntaxProblem("the host name must be a single word without spaces")
    if argument.startswith("["):
        try:
            check_domain(argument, smtputf8=True)
        except AddressSyntaxError as exc:
            raise SyntaxProblem(str(exc)) from None
