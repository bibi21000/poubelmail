"""Shared data and helpers of the built-in checks."""

from __future__ import annotations

import ipaddress
import re

#: Top-level domains that never resolve on the public Internet (RFC 2606, RFC 6761, and the
#: names commonly used on private networks).
RESERVED_TLDS = frozenset(
    [
        "localhost",
        "local",
        "localdomain",
        "test",
        "invalid",
        "example",
        "internal",
        "intranet",
        "lan",
        "home",
        "corp",
        "private",
        "arpa",
    ]
)
#: Domains reserved for documentation (RFC 2606).
RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org", "example.edu"})

URL_SHORTENERS = frozenset(
    [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "tiny.cc",
        "rb.gy",
        "t.ly",
        "v.gd",
        "s.id",
        "lnkd.in",
        "bl.ink",
        "soo.gd",
        "shorte.st",
        "adf.ly",
        "bit.do",
    ]
)

#: Providers of free mailboxes whose domains publish a strict DMARC policy: a message sent
#: with such a From address through another server fails DMARC.
FREEMAIL_DOMAINS = frozenset(
    [
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.fr",
        "ymail.com",
        "aol.com",
        "outlook.com",
        "hotmail.com",
        "hotmail.fr",
        "live.com",
        "live.fr",
        "msn.com",
        "icloud.com",
        "me.com",
        "mac.com",
        "protonmail.com",
        "proton.me",
        "gmx.com",
        "gmx.net",
        "gmx.fr",
        "mail.com",
        "orange.fr",
        "free.fr",
        "laposte.net",
        "wanadoo.fr",
        "sfr.fr",
    ]
)

#: Phrases that spam filters weigh. Plugins may extend this list.
SPAM_PHRASES: list[str] = [
    "100% free",
    "100% guaranteed",
    "act now",
    "all new",
    "buy now",
    "cash bonus",
    "casino",
    "click here",
    "click below",
    "congratulations",
    "credit card",
    "double your",
    "earn money",
    "extra income",
    "free gift",
    "free money",
    "get paid",
    "guarantee",
    "limited time",
    "lose weight",
    "make money",
    "no obligation",
    "once in a lifetime",
    "order now",
    "risk free",
    "special promotion",
    "this is not spam",
    "urgent",
    "viagra",
    "you have been selected",
    "you have won",
    "you're a winner",
    # French
    "cliquez ici",
    "félicitations",
    "gagnez de l'argent",
    "gagnant",
    "gratuit",
    "offre exclusive",
    "offre limitée",
    "profitez-en",
    "sans engagement",
    "vous avez gagné",
    "100% gratuit",
]

_IPV4_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def is_ip(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return bool(_IPV4_HOST.match(host))
    return True


def is_non_public_host(host: str) -> bool:
    """True for hosts that cannot be reached from the public Internet."""
    host = host.lower().strip(".")
    if not host:
        return False
    if is_ip(host):
        try:
            return not ipaddress.ip_address(host.strip("[]")).is_global
        except ValueError:
            return True
    if "." not in host:
        return True
    return host.rpartition(".")[2] in RESERVED_TLDS or host in RESERVED_DOMAINS


def spam_phrases_in(text: str) -> list[str]:
    lowered = text.lower()
    return [phrase for phrase in SPAM_PHRASES if phrase in lowered]


def human_size(size: int) -> str:
    value = float(size)
    for unit in ("bytes", "KB", "MB"):
        if value < 1024 or unit == "MB":
            return f"{value:.0f} {unit}" if unit == "bytes" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} bytes"  # pragma: no cover
