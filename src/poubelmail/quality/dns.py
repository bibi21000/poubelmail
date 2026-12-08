"""DNS access for the checks that need it (SPF, DMARC, DKIM keys, MX, reverse DNS).

poubelmail works offline by default: without a resolver those checks are skipped and a single
informational finding says so. A resolver is any object with the methods of :class:`Resolver`;
:class:`DnsPythonResolver` is the implementation based on the optional ``dnspython`` package
(``pip install poubelmail[quality-dns]``).
"""

from __future__ import annotations

from typing import Protocol


class DnsLookupError(Exception):
    """The lookup itself failed (timeout, server failure): the answer is unknown."""


class Resolver(Protocol):
    """What the DNS checks need. A name without records is an empty result, not an error."""

    def txt(self, name: str) -> list[str]:
        """The TXT records of ``name`` (the strings of a record are joined)."""

    def mx(self, name: str) -> list[str]:
        """The mail exchangers of ``name``."""

    def addresses(self, name: str) -> list[str]:
        """The A and AAAA addresses of ``name``."""

    def ptr(self, ip: str) -> list[str]:
        """The reverse names of an IP address."""


class DnsPythonResolver:
    """:class:`Resolver` backed by ``dnspython``."""

    def __init__(self, timeout: float = 3.0, nameservers: list[str] | None = None) -> None:
        try:
            import dns.resolver
        except ImportError as exc:
            raise RuntimeError(
                "DNS checks need dnspython: pip install 'poubelmail[quality-dns]'"
            ) from exc
        self._dns = dns
        self._resolver = dns.resolver.Resolver()
        self._resolver.lifetime = timeout
        self._resolver.timeout = timeout
        if nameservers:
            self._resolver.nameservers = nameservers

    def _query(self, name: str, rdtype: str) -> list:
        resolver_module = self._dns.resolver
        try:
            return list(self._resolver.resolve(name, rdtype))
        except (
            resolver_module.NXDOMAIN,
            resolver_module.NoAnswer,
            resolver_module.NoNameservers,
        ):
            return []
        except Exception as exc:  # timeout, malformed answer...
            raise DnsLookupError(f"{rdtype} lookup of {name} failed: {exc}") from exc

    def txt(self, name: str) -> list[str]:
        return [
            b"".join(record.strings).decode("utf-8", "replace")
            for record in self._query(name, "TXT")
        ]

    def mx(self, name: str) -> list[str]:
        return [str(record.exchange).rstrip(".") for record in self._query(name, "MX")]

    def addresses(self, name: str) -> list[str]:
        found: list[str] = []
        for rdtype in ("A", "AAAA"):
            found.extend(str(record) for record in self._query(name, rdtype))
        return found

    def ptr(self, ip: str) -> list[str]:
        reverse = self._dns.reversename.from_address(ip)
        return [str(record).rstrip(".") for record in self._query(str(reverse), "PTR")]
