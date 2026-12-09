"""Authentication checks that need DNS: SPF, DMARC, DKIM keys, MX, reverse DNS.

They run only when the analysis was given a resolver; otherwise a single informational finding
lists what was not evaluated.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Iterator

from poubelmail.quality.checks.auth import dkim_signatures
from poubelmail.quality.context import MailContext
from poubelmail.quality.dns import DnsLookupError, Resolver
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "authentication"
_SPF_LOOKUP_TERMS = re.compile(
    r"^[+\-~?]?(?:include:|a(?::|/|$)|mx(?::|/|$)|ptr|exists:|redirect=)"
)


def _tags(record: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in record.split(";"):
        name, sep, value = item.partition("=")
        if sep and name.strip().lower() not in result:
            result[name.strip().lower()] = value.strip()
    return result


def _parents(domain: str) -> list[str]:
    """``a.b.example.com`` -> the domain, then its parents down to two labels."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]


def rsa_key_bits(public_key_b64: str) -> int | None:
    """Estimate the size of an RSA key from the length of its base64 SubjectPublicKeyInfo.

    The DER encoding is 94 bytes for 512 bits, 162 for 1024, 294 for 2048, 550 for 4096.
    """
    try:
        der = base64.b64decode(public_key_b64 + "=" * (-len(public_key_b64) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(der) < 60:
        return None
    for limit, bits in ((110, 512), (140, 768), (200, 1024), (250, 1536), (360, 2048), (480, 3072)):
        if len(der) <= limit:
            return bits
    return 4096


@check(
    "dns.skipped",
    category=CAT,
    section="external",
    description="Tells when the DNS checks are not run",
)
def dns_skipped(ctx: MailContext) -> Iterator[F]:
    """Tells when the DNS checks are not run."""
    if ctx.dns is None:
        yield F(
            "dns.skipped", S.INFO, "DNS checks were not run (offline mode)",
            detail="Not evaluated: SPF record, DMARC policy, DKIM public key, MX of the sender "
            "domain, reverse DNS of the sending IP.",
            recommendation="Run the analysis with DNS enabled (?dns=1 or --quality-dns) once "
            "the sender domain is configured.",
        )  # fmt: skip


@check(
    "dns.spf",
    category=CAT,
    section="external",
    description="SPF record of the envelope sender domain",
)
def spf(ctx: MailContext) -> Iterator[F]:
    """SPF record of the envelope sender domain."""
    resolver = ctx.dns
    domain = ctx.envelope_domain or ctx.from_domain
    if resolver is None or not domain:
        return
    try:
        records = [r for r in resolver.txt(domain) if r.lower().startswith("v=spf1")]
    except DnsLookupError as exc:
        yield _lookup_failed(exc)
        return
    if not records:
        yield F(
            "dns.spf.missing", S.MAJOR, f"{domain} has no SPF record",
            recommendation=f"Publish a TXT record on {domain}, for instance "
            "'v=spf1 include:<your provider> -all'.",
            location=domain,
        )  # fmt: skip
        return
    if len(records) > 1:
        yield F(
            "dns.spf.multiple", S.CRITICAL, f"{domain} has {len(records)} SPF records",
            detail="More than one SPF record is a permanent error: SPF fails for every message.",
            recommendation="Merge the records into one.", location=domain,
        )  # fmt: skip
    terms = records[0].split()[1:]
    qualifiers = [t for t in terms if re.fullmatch(r"[+\-~?]?all", t.lower())]
    if not qualifiers:
        yield F(
            "dns.spf.no_all", S.MAJOR, f"The SPF record of {domain} does not end with 'all'",
            recommendation="End the record with '-all' (or '~all' while you are testing).",
            location=domain,
        )  # fmt: skip
    elif qualifiers[-1].lower() in ("+all", "all", "?all"):
        severity = S.CRITICAL if qualifiers[-1].lower() in ("+all", "all") else S.MAJOR
        yield F(
            "dns.spf.permissive", severity, f"The SPF record of {domain} allows any server",
            detail=f"It ends with {qualifiers[-1]!r}: it authorises everybody (or nobody in "
            "particular), which is worthless for filtering.",
            recommendation="End the record with '-all' or '~all'.", location=domain,
        )  # fmt: skip
    if any(t.lower().lstrip("+-~?").startswith("ptr") for t in terms):
        yield F(
            "dns.spf.ptr", S.MINOR, f"The SPF record of {domain} uses the 'ptr' mechanism",
            detail="'ptr' is deprecated (RFC 7208) and slow.",
            recommendation="Replace 'ptr' with ip4:/ip6:/include: mechanisms.", location=domain,
        )  # fmt: skip
    lookups = sum(1 for t in terms if _SPF_LOOKUP_TERMS.match(t.lower()))
    if lookups > 10:
        yield F(
            "dns.spf.too_many_lookups", S.MAJOR,
            f"The SPF record of {domain} has {lookups} DNS-lookup mechanisms",
            detail="More than 10 lookups is a permanent error (included records count too).",
            recommendation="Flatten the record or remove unused includes.", location=domain,
        )  # fmt: skip


@check("dns.dmarc", category=CAT, section="external", description="DMARC policy of the From domain")
def dmarc(ctx: MailContext) -> Iterator[F]:
    """DMARC policy of the From domain."""
    resolver = ctx.dns
    domain = ctx.from_domain
    if resolver is None or not domain:
        return
    record = ""
    try:
        for candidate in _parents(domain):
            found = [
                r for r in resolver.txt(f"_dmarc.{candidate}") if r.lower().startswith("v=dmarc1")
            ]
            if found:
                record = found[0]
                break
    except DnsLookupError as exc:
        yield _lookup_failed(exc)
        return
    if not record:
        yield F(
            "dns.dmarc.missing", S.MAJOR, f"{domain} has no DMARC record",
            detail="Gmail, Yahoo and Outlook.com require a DMARC policy from bulk senders.",
            recommendation=f"Publish a TXT record on _dmarc.{domain}: "
            "'v=DMARC1; p=none; rua=mailto:dmarc@your-domain', then tighten the policy.",
            location=f"_dmarc.{domain}",
        )  # fmt: skip
        return
    tags = _tags(record)
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        yield F(
            "dns.dmarc.invalid", S.MAJOR, f"The DMARC record of {domain} has no valid policy",
            detail=record, recommendation="Set p=none, p=quarantine or p=reject.",
            location=f"_dmarc.{domain}",
        )  # fmt: skip
    elif policy == "none":
        yield F(
            "dns.dmarc.monitoring_only", S.MINOR, f"The DMARC policy of {domain} is p=none",
            detail="Accepted by the big providers but it protects nobody from spoofing.",
            recommendation="Move to p=quarantine, then p=reject, once the reports are clean.",
            location=f"_dmarc.{domain}",
        )  # fmt: skip
    pct = tags.get("pct", "100")
    if pct.isdigit() and int(pct) < 100:
        yield F(
            "dns.dmarc.partial", S.MINOR, f"The DMARC policy of {domain} applies to {pct}% only",
            recommendation="Raise pct to 100.", location=f"_dmarc.{domain}",
        )  # fmt: skip
    if "rua" not in tags:
        yield F(
            "dns.dmarc.no_reports", S.MINOR, f"The DMARC record of {domain} has no rua= address",
            detail="Without aggregate reports you cannot see who fails authentication.",
            recommendation="Add rua=mailto:<address> to receive the reports.",
            location=f"_dmarc.{domain}",
        )  # fmt: skip


@check(
    "dns.dkim", category=CAT, section="external", description="DKIM public keys published in DNS"
)
def dkim_keys(ctx: MailContext) -> Iterator[F]:
    """DKIM public keys published in DNS."""
    resolver = ctx.dns
    if resolver is None:
        return
    for signature in dkim_signatures(ctx):
        if not signature.domain or not signature.selector:
            continue
        name = f"{signature.selector}._domainkey.{signature.domain}"
        try:
            records = [r for r in resolver.txt(name) if "p=" in r.replace(" ", "")]
        except DnsLookupError as exc:
            yield _lookup_failed(exc)
            continue
        if not records:
            yield F(
                "dns.dkim.key_missing", S.CRITICAL, f"No DKIM key is published at {name}",
                detail="The signature cannot be verified: it counts as a failure.",
                recommendation="Publish the public key as a TXT record at that name.",
                location=name,
            )  # fmt: skip
            continue
        tags = _tags(records[0].replace("\n", ""))
        key = re.sub(r"\s+", "", tags.get("p", ""))
        if not key:
            yield F(
                "dns.dkim.key_revoked", S.CRITICAL, f"The DKIM key at {name} is revoked (empty p=)",
                recommendation="Publish a valid key, or sign with another selector.",
                location=name,
            )  # fmt: skip
            continue
        if tags.get("t", "").lower().split(":")[0] == "y" or "y" in tags.get("t", "").split(":"):
            yield F(
                "dns.dkim.testing", S.MAJOR, f"The DKIM key at {name} is in test mode (t=y)",
                detail="Receivers are told to ignore the verification result.",
                recommendation="Remove t=y once DKIM works.", location=name,
            )  # fmt: skip
        if tags.get("k", "rsa").lower() == "rsa":
            bits = rsa_key_bits(key)
            if bits is not None and bits < 1024:
                yield F(
                    "dns.dkim.key_too_short", S.MAJOR, f"The DKIM key at {name} has {bits} bits",
                    detail="Gmail requires at least 1024 bits; shorter keys are rejected.",
                    recommendation="Generate a 2048-bit RSA key.", location=name,
                )  # fmt: skip
            elif bits == 1024:
                yield F(
                    "dns.dkim.key_weak", S.MINOR, f"The DKIM key at {name} is a 1024-bit key",
                    detail="1024 bits is the minimum accepted today and is considered weak.",
                    recommendation="Generate a 2048-bit RSA key.", location=name,
                )  # fmt: skip


@check(
    "dns.mx",
    category=CAT,
    section="external",
    description="The sender domains can receive replies and bounces",
)
def sender_mx(ctx: MailContext) -> Iterator[F]:
    """The sender domains can receive replies and bounces."""
    resolver = ctx.dns
    if resolver is None:
        return
    checked: set[str] = set()
    for code, severity, domain in (
        ("dns.from_domain.no_mx", S.MAJOR, ctx.from_domain),
        ("dns.envelope_domain.no_mx", S.MINOR, ctx.envelope_domain),
    ):
        if not domain or domain in checked:
            continue
        checked.add(domain)
        try:
            deliverable = bool(resolver.mx(domain) or resolver.addresses(domain))
        except DnsLookupError as exc:
            yield _lookup_failed(exc)
            continue
        if not deliverable:
            yield F(
                code, severity, f"{domain} has no MX record (and no address)",
                detail="Replies and bounces cannot be delivered: it looks like a fake sender.",
                recommendation=f"Publish an MX record for {domain}.", location=domain,
            )  # fmt: skip


@check(
    "dns.ptr",
    category=CAT,
    section="external",
    description="Forward-confirmed reverse DNS of the sending IP",
)
def reverse_dns(ctx: MailContext) -> Iterator[F]:
    """Forward-confirmed reverse DNS of the sending IP."""
    resolver = ctx.dns
    hop = ctx.hop
    if resolver is None or hop is None or not hop.ip:
        return
    try:
        address = ipaddress.ip_address(hop.ip)
    except ValueError:
        return
    if not address.is_global:
        return
    try:
        names = resolver.ptr(hop.ip)
        confirmed = [n for n in names if hop.ip in resolver.addresses(n)]
    except DnsLookupError as exc:
        yield _lookup_failed(exc)
        return
    if not names:
        yield F(
            "dns.ptr.missing", S.MAJOR, f"The sending IP {hop.ip} has no reverse DNS",
            detail="Gmail, Yahoo and iCloud require valid forward and reverse DNS.",
            recommendation="Ask your hosting provider to set a PTR record for the sending IP.",
            location=hop.ip,
        )  # fmt: skip
    elif not confirmed:
        yield F(
            "dns.ptr.mismatch", S.MAJOR,
            f"The reverse DNS of {hop.ip} ({names[0]}) does not resolve back to it",
            recommendation="Make the PTR name resolve (A/AAAA) to the sending IP.",
            location=hop.ip,
        )  # fmt: skip


def _lookup_failed(exc: Exception) -> F:
    return F(
        "dns.lookup_failed", S.MINOR, "A DNS lookup failed",
        detail=str(exc),
        recommendation="Check the DNS connectivity of the poubelmail host and analyse again.",
    )  # fmt: skip


__all__ = ["Resolver", "rsa_key_bits"]
