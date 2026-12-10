"""ARC (RFC 8617): the seals added by the servers that forward or rewrite a message.

Apple asks for ARC headers on forwarded mail (https://support.apple.com/102322), Gmail and
Outlook.com weigh them too. Two checks:

* ``arc.chain`` reads the ``ARC-Authentication-Results`` / ``ARC-Message-Signature`` /
  ``ARC-Seal`` sets: complete instances ``i=1..N``, the ``cv=`` chain validation status, the tags
  and algorithms, what the message signature covers, the body hash of the last hop. With DNS it
  also **decrypts** the last ``ARC-Message-Signature`` and every ``ARC-Seal`` with the public key
  of its domain, like a receiver does (the cryptography is shared with ``dkim.decrypt``).
* ``arc.forwarding`` spots a message that was forwarded (``Resent-*``, ``X-Forwarded-*``)
  without any ARC header.

Findings are ``arc.chain.*`` and ``arc.forwarded.*``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from poubelmail.quality.checks.auth import DkimSignature, body_hash, parse_dkim_signature
from poubelmail.quality.checks.dkim_decrypt import (
    _DIGEST_SIZE,
    _b64,
    _record_tags,
    canonical_header,
    ed25519_verify,
    field_name,
    header_fields,
    parse_rsa_public_key,
    rsa_decrypt,
)
from poubelmail.quality.context import MailContext
from poubelmail.quality.dns import DnsLookupError, Resolver
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import SECTION_EXTERNAL, check

CAT = "authentication"
MAX_INSTANCES = 50
#: RFC 8617 section 4.1.2: only these algorithms are allowed for ARC.
ALGORITHMS = ("rsa-sha256", "ed25519-sha256")
#: Headers that tell that a message went through a forwarder.
FORWARD_HEADERS = (
    "Resent-From",
    "Resent-Sender",
    "Resent-To",
    "Resent-Date",
    "Resent-Message-ID",
    "X-Forwarded-To",
    "X-Forwarded-For",
    "X-Forwarded-Encrypted",
)
_AAR, _AMS, _AS = "arc-authentication-results", "arc-message-signature", "arc-seal"
_KINDS = (_AAR, _AMS, _AS)
_SEAL_TAGS = ("i", "a", "b", "cv", "d", "s")
_MESSAGE_TAGS = ("i", "a", "b", "bh", "d", "h", "s")


@dataclass
class ArcHeader:
    """One ARC header field: the raw field and its tags."""

    kind: str
    field: bytes
    signature: DkimSignature
    instance: int | None

    @property
    def tags(self) -> dict[str, str]:
        return self.signature.tags

    @property
    def domain(self) -> str:
        return self.signature.domain


@dataclass
class ArcSet:
    """The (up to) three headers of one instance."""

    instance: int
    headers: dict[str, list[ArcHeader]] = field(default_factory=dict)

    def one(self, kind: str) -> ArcHeader | None:
        found = self.headers.get(kind) or []
        return found[0] if len(found) == 1 else None


def _value(raw_field: bytes) -> str:
    text = raw_field.partition(b":")[2].decode("latin-1")
    return re.sub(r"\r?\n(?=[ \t])", "", text).strip()


def _instance(tags: dict[str, str]) -> int | None:
    value = tags.get("i", "").strip()
    return int(value) if value.isdigit() and 1 <= int(value) <= MAX_INSTANCES else None


def arc_headers(ctx: MailContext) -> list[ArcHeader]:
    """The ARC header fields of the message, in the order they appear."""
    result: list[ArcHeader] = []
    for raw_field in header_fields(ctx.header_bytes):
        kind = field_name(raw_field)
        if kind not in _KINDS:
            continue
        value = _value(raw_field)
        if kind == _AAR:
            # "i=1; mx.example; spf=pass ..." : only the instance tag is a tag
            first, _, rest = value.partition(";")
            signature = parse_dkim_signature(first)
            signature.tags["authserv-id"] = rest.partition(";")[0].strip()
        else:
            signature = parse_dkim_signature(value)
        result.append(ArcHeader(kind, raw_field, signature, _instance(signature.tags)))
    return result


def arc_sets(headers: list[ArcHeader]) -> dict[int, ArcSet]:
    sets: dict[int, ArcSet] = {}
    for header in headers:
        if header.instance is not None:
            sets.setdefault(header.instance, ArcSet(header.instance)).headers.setdefault(
                header.kind, []
            ).append(header)
    return sets


# ---------------------------------------------------------------------------- the chain


@check(
    "arc.chain",
    category=CAT,
    section=SECTION_EXTERNAL,
    description="ARC seals of the forwarding servers: structure, chain status and signatures",
)
def arc_chain(ctx: MailContext) -> Iterator[F]:
    """Validate the ARC chain of a message."""
    headers = arc_headers(ctx)
    if not headers:
        return
    problems = list(_structure(headers))
    yield from problems
    if any(f.severity >= S.CRITICAL for f in problems):
        return  # a broken structure cannot be verified
    sets = arc_sets(headers)
    chain = [sets[i] for i in sorted(sets)]
    yield from _tags_and_status(chain)
    last = chain[-1]
    ams, seal = last.one(_AMS), last.one(_AS)
    assert ams is not None
    assert seal is not None
    domains = " -> ".join((s.one(_AS) or seal).domain or "?" for s in chain)
    yield from _body(ctx, ams)
    if ctx.dns is None:
        yield F(
            "arc.chain.not_verified", S.INFO,
            f"The ARC chain ({len(chain)} hop(s): {domains}) was not decrypted (no DNS)",
            detail="The public keys are in DNS: run the analysis with DNS enabled to decrypt the "
            "ARC-Message-Signature and the ARC-Seals.",
            recommendation="Enable the DNS checks (?dns=1 or --quality-dns).",
        )  # fmt: skip
        return
    verified = yield from _signatures(ctx, ctx.dns, chain)
    if verified:
        yield F(
            "arc.chain.verified", S.INFO,
            f"The ARC chain of {len(chain)} hop(s) verifies: {domains}",
            detail="The last ARC-Message-Signature and every ARC-Seal decrypt with the public "
            "key of their domain.",
        )  # fmt: skip


def _structure(headers: list[ArcHeader]) -> Iterator[F]:
    for header in headers:
        if header.instance is None:
            yield F(
                "arc.chain.invalid_instance", S.CRITICAL,
                f"{_pretty(header.kind)} without a valid instance number",
                detail=f"i={header.tags.get('i', '')!r}: it must be an integer from 1 to "
                f"{MAX_INSTANCES}.",
                recommendation="Fix the ARC implementation of the forwarding server.",
                location=_pretty(header.kind),
            )  # fmt: skip
    sets = arc_sets(headers)
    for instance in sorted(sets):
        for kind in _KINDS:
            count = len(sets[instance].headers.get(kind) or [])
            if count > 1:
                yield F(
                    "arc.chain.duplicate", S.CRITICAL,
                    f"Instance {instance} has {count} {_pretty(kind)} headers",
                    detail="Each instance has exactly one of each ARC header.",
                    recommendation="A forwarder must add one ARC set per hop.",
                    location=f"i={instance}",
                )  # fmt: skip
            elif count == 0:
                yield F(
                    "arc.chain.incomplete", S.CRITICAL,
                    f"Instance {instance} has no {_pretty(kind)}",
                    detail="An ARC set is made of ARC-Authentication-Results, "
                    "ARC-Message-Signature and ARC-Seal; receivers ignore a broken chain.",
                    recommendation="Add the three headers for each hop.",
                    location=f"i={instance}",
                )  # fmt: skip
    expected = list(range(1, len(sets) + 1))
    if sets and sorted(sets) != expected:
        yield F(
            "arc.chain.gap", S.CRITICAL, "The ARC instance numbers are not 1..N without a gap",
            detail=f"Found i={', '.join(map(str, sorted(sets)))}.",
            recommendation="Number the ARC sets 1, 2, 3... in the order of the hops.",
        )  # fmt: skip


def _tags_and_status(chain: list[ArcSet]) -> Iterator[F]:
    for arc_set in chain:
        where = f"i={arc_set.instance}"
        seal, ams, aar = arc_set.one(_AS), arc_set.one(_AMS), arc_set.one(_AAR)
        assert seal is not None
        assert ams is not None
        assert aar is not None
        for header, required in ((seal, _SEAL_TAGS), (ams, _MESSAGE_TAGS)):
            missing = [t for t in required if not header.tags.get(t)]
            if missing:
                yield F(
                    "arc.chain.missing_tag", S.CRITICAL,
                    f"{_pretty(header.kind)} {where} lacks the tag(s): {', '.join(missing)}",
                    recommendation="Fix the ARC implementation of the forwarding server.",
                    location=where,
                )  # fmt: skip
        if not aar.tags.get("authserv-id"):
            yield F(
                "arc.chain.missing_tag", S.MAJOR,
                f"ARC-Authentication-Results {where} has no authserv-id",
                detail="It must read 'i=N; <authserv-id>; <results>'.", location=where,
            )  # fmt: skip
        for header in (seal, ams):
            algorithm = header.tags.get("a", "").lower()
            if algorithm and algorithm not in ALGORITHMS:
                yield F(
                    "arc.chain.weak_algorithm", S.MAJOR,
                    f"{_pretty(header.kind)} {where} uses a={algorithm}",
                    detail="RFC 8617 only allows rsa-sha256 and ed25519-sha256 for ARC.",
                    recommendation="Sign with rsa-sha256 (2048 bits) or ed25519-sha256.",
                    location=where,
                )  # fmt: skip
        if seal.tags.get("h"):
            yield F(
                "arc.chain.seal_headers", S.MAJOR,
                f"ARC-Seal {where} has an h= tag",
                detail="An ARC-Seal signs the ARC sets only; h= is not allowed.",
                location=where,
            )  # fmt: skip
        signed = ams.signature.signed_headers
        if any(h.startswith("arc-") for h in signed):
            yield F(
                "arc.chain.ams_signs_arc", S.MAJOR,
                f"ARC-Message-Signature {where} signs ARC headers",
                detail="h= must not list ARC-Seal or ARC-Message-Signature.",
                location=where,
            )  # fmt: skip
        if signed and "from" not in signed:
            yield F(
                "arc.chain.from_not_signed", S.MAJOR,
                f"ARC-Message-Signature {where} does not sign From",
                recommendation="List from in h=, like DKIM does.", location=where,
            )  # fmt: skip
        cv = seal.tags.get("cv", "").lower()
        if arc_set.instance == 1 and cv and cv != "none":
            yield F(
                "arc.chain.bad_first_cv", S.CRITICAL,
                f"The first ARC-Seal has cv={cv}, it must be cv=none",
                location=where,
            )  # fmt: skip
        elif arc_set.instance > 1 and cv and cv not in ("pass", "fail"):
            yield F(
                "arc.chain.bad_cv", S.CRITICAL,
                f"ARC-Seal {where} has cv={cv}: only pass or fail after the first hop",
                location=where,
            )  # fmt: skip
        if cv == "fail":
            yield F(
                "arc.chain.failed", S.CRITICAL,
                f"The ARC chain was already broken at hop {arc_set.instance} ({seal.domain})",
                detail="That server found cv=fail: from there the chain cannot be trusted and "
                "receivers ignore ARC.",
                recommendation="Find the hop that modified the message or its signatures.",
                location=where,
            )  # fmt: skip


def _body(ctx: MailContext, ams: ArcHeader) -> Iterator[F]:
    """The last hop signed the message as it is now: its body hash must match."""
    expected = ams.tags.get("bh", "")
    computed = body_hash(ctx.body_bytes, ams.signature)
    if computed is not None and expected and computed != expected:
        yield F(
            "arc.chain.body_hash_mismatch", S.CRITICAL,
            "The body does not match the body hash of the last ARC-Message-Signature",
            detail=f"Signed by {ams.domain}: the body was modified after the last ARC hop.",
            recommendation="Do not alter a message after sealing it (or add a new ARC set).",
            location=f"i={ams.instance}",
        )  # fmt: skip


# ---------------------------------------------------------------------------- signatures


def _pretty(kind: str) -> str:
    return {"arc-authentication-results": "ARC-Authentication-Results"}.get(
        kind, "-".join(part.capitalize() for part in kind.split("-"))
    )


def _empty_b(raw_field: bytes) -> bytes:
    return re.sub(rb"(?<=[;:\s])(b[ \t\r\n]*=)[^;]*", rb"\1", raw_field, count=1)


def message_data(ctx: MailContext, ams: ArcHeader) -> bytes:
    """What the ARC-Message-Signature signs: the ``h=`` headers, then itself with an empty b=."""
    fields = header_fields(ctx.header_bytes)
    method = ams.signature.canonicalization[0]
    used: dict[str, int] = {}
    data = b""
    for name in ams.signature.signed_headers:
        instances = [f for f in fields if field_name(f) == name]
        taken = used.get(name, 0)
        if taken < len(instances):
            data += canonical_header(instances[-1 - taken], method) + b"\r\n"
            used[name] = taken + 1
    return data + canonical_header(_empty_b(ams.field), method)


def seal_data(chain: list[ArcSet], index: int) -> bytes:
    """What the ARC-Seal of ``chain[index]`` signs: the ARC sets up to it, relaxed."""
    parts: list[bytes] = []
    for position, arc_set in enumerate(chain[: index + 1]):
        aar, ams, seal = arc_set.one(_AAR), arc_set.one(_AMS), arc_set.one(_AS)
        assert aar is not None
        assert ams is not None
        assert seal is not None
        own = seal.field if position < index else _empty_b(seal.field)
        parts += [
            canonical_header(aar.field, "relaxed"),
            canonical_header(ams.field, "relaxed"),
            canonical_header(own, "relaxed"),
        ]
    return b"\r\n".join(parts)


def _signatures(ctx: MailContext, resolver: Resolver, chain: list[ArcSet]) -> Iterator[F]:
    """Decrypt the last message signature and every seal; the generator returns ``all_ok``."""
    all_ok = True
    last = chain[-1].one(_AMS)
    assert last is not None
    jobs = [("ARC-Message-Signature", last, message_data(ctx, last))]
    for index, arc_set in enumerate(chain):
        seal = arc_set.one(_AS)
        assert seal is not None
        jobs.append(("ARC-Seal", seal, seal_data(chain, index)))
    for label, header, data in jobs:
        status, detail = _decrypt(resolver, header, data)
        where = f"{label} i={header.instance} d={header.domain}"
        if status == "ok":
            continue
        all_ok = False
        severity, code, title = {
            "bad": (
                S.CRITICAL, "arc.chain.bad_signature", f"The {label} of hop {header.instance} "
                f"({header.domain}) does not verify",
            ),
            "nokey": (
                S.MAJOR, "arc.chain.key_missing",
                f"No public key for the {label} of hop {header.instance} ({header.domain})",
            ),
            "lookup": (
                S.MINOR, "arc.chain.key_lookup_failed",
                f"The key of the {label} of hop {header.instance} could not be fetched",
            ),
            "invalid": (
                S.CRITICAL, "arc.chain.key_invalid",
                f"The key of the {label} of hop {header.instance} ({header.domain}) is unusable",
            ),
        }[status]  # fmt: skip
        yield F(
            code, severity, title, detail=detail,
            recommendation="A receiver that cannot verify the chain ignores ARC: the forwarder "
            "must sign with a key published in DNS and must not alter sealed data.",
            location=where,
        )  # fmt: skip
    return all_ok


def _decrypt(resolver: Resolver, header: ArcHeader, data: bytes) -> tuple[str, str]:
    """``(status, detail)``: ok, bad, nokey, lookup or invalid."""
    tags = header.tags
    kind, _, hash_name = tags.get("a", "").lower().partition("-")
    sig_bytes = _b64(tags.get("b", ""))
    if kind not in ("rsa", "ed25519") or hash_name not in _DIGEST_SIZE or sig_bytes is None:
        return "bad", "The algorithm or the b= value of the signature cannot be used."
    name = f"{tags.get('s', '')}._domainkey.{header.domain}"
    try:
        records = [r for r in resolver.txt(name) if "p=" in r.replace(" ", "")]
    except DnsLookupError as exc:
        return "lookup", f"{name}: {exc}"
    if not records:
        return "nokey", f"No TXT record at {name}."
    record = _record_tags(records[0])
    if not record.get("p"):
        return "invalid", f"The key at {name} is revoked (empty p=)."
    key = _b64(record["p"] + "=" * (-len(record["p"]) % 4))
    if key is None:
        return "invalid", f"The key at {name} is not valid base64."
    if record.get("k", "rsa").lower() != kind:
        return "invalid", f"The signature is {kind} but the key at {name} is k={record.get('k')}."
    computed = hashlib.new(hash_name, data).digest()
    if kind == "rsa":
        try:
            n, e = parse_rsa_public_key(key)
        except ValueError as exc:
            return "invalid", f"{name}: {exc}"
        result = rsa_decrypt(n, e, sig_bytes, hash_name, computed)
        if result.status == "ok":
            return "ok", ""
        return "bad", (
            f"The signature does not decrypt to the hash of the signed data with the key at "
            f"{name} (status: {result.status}): the data was modified after signing, or another "
            "key signed."
        )
    if ed25519_verify(key, computed, sig_bytes):
        return "ok", ""
    return "bad", f"The Ed25519 verification failed with the key at {name}."


# ---------------------------------------------------------------------------- forwarding


@check(
    "arc.forwarding",
    category=CAT,
    section=SECTION_EXTERNAL,
    description="A forwarded message without ARC headers",
)
def arc_forwarding(ctx: MailContext) -> Iterator[F]:
    """Resent-* / X-Forwarded-* headers without any ARC set."""
    if ctx.header_lines("ARC-Seal"):
        return
    found = [h for h in FORWARD_HEADERS if ctx.header_lines(h)]
    if found:
        yield F(
            "arc.forwarded.no_arc", S.MINOR, "The message was forwarded without ARC headers",
            detail=f"Forwarding headers: {', '.join(found)}. A forwarder breaks SPF (and often "
            "DKIM): ARC lets the next receiver trust the authentication done before the "
            "forward. Apple requires ARC headers on forwarded mail.",
            recommendation="Make the forwarding server add ARC-Authentication-Results, "
            "ARC-Message-Signature and ARC-Seal (RFC 8617).",
        )  # fmt: skip
