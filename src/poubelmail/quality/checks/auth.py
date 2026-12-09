"""Authentication checks that work offline: DKIM signatures (structure, body hash), alignment."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from poubelmail.quality.context import MailContext, domains_aligned
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import check

CAT = "authentication"

#: Headers a signature should cover, with the reason.
RECOMMENDED_SIGNED = ("from", "to", "subject", "date", "message-id", "mime-version")
_REQUIRED_TAGS = ("v", "a", "d", "s", "h", "bh", "b")
_WSP = re.compile(rb"[ \t]+")


@dataclass
class DkimSignature:
    """A parsed ``DKIM-Signature`` header."""

    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    duplicate_tags: list[str] = field(default_factory=list)

    @property
    def domain(self) -> str:
        return self.tags.get("d", "").lower()

    @property
    def selector(self) -> str:
        return self.tags.get("s", "")

    @property
    def signed_headers(self) -> list[str]:
        return [h.strip().lower() for h in self.tags.get("h", "").split(":") if h.strip()]

    @property
    def canonicalization(self) -> tuple[str, str]:
        header, _, body = self.tags.get("c", "simple/simple").partition("/")
        return header.strip().lower() or "simple", body.strip().lower() or "simple"

    @property
    def label(self) -> str:
        return f"DKIM-Signature d={self.domain or '?'} s={self.selector or '?'}"


def parse_dkim_signature(value: str) -> DkimSignature:
    """Parse the tag=value list of a DKIM-Signature header (RFC 6376 section 3.2)."""
    signature = DkimSignature(value)
    for item in value.split(";"):
        name, sep, tag_value = item.partition("=")
        name = name.strip()
        if not sep or not name:
            continue
        # Whitespace inside the value is ignored (the base64 values are folded).
        cleaned = re.sub(r"\s+", "", tag_value) if name in ("b", "bh", "h", "z") else tag_value
        if name in signature.tags:
            signature.duplicate_tags.append(name)
            continue
        signature.tags[name] = cleaned.strip()
    return signature


def dkim_signatures(ctx: MailContext) -> list[DkimSignature]:
    return [parse_dkim_signature(h.raw) for h in ctx.header_lines("DKIM-Signature")]


def canonicalize_body(body: bytes, method: str) -> bytes:
    """RFC 6376 sections 3.4.3 (simple) and 3.4.4 (relaxed) body canonicalization."""
    body = re.sub(rb"\r?\n", b"\r\n", body)
    if method == "relaxed":
        lines = [_WSP.sub(b" ", line).rstrip(b" ") for line in body.split(b"\r\n")]
        body = b"\r\n".join(lines)
        body = body.rstrip(b"\r\n")
        return body + b"\r\n" if body else b""
    body = body.rstrip(b"\r\n")
    return body + b"\r\n"


def body_hash(body: bytes, signature: DkimSignature) -> str | None:
    """The base64 body hash the signature should carry, or ``None`` if it cannot be computed."""
    algorithm = signature.tags.get("a", "").lower().rpartition("-")[2]
    if algorithm not in ("sha256", "sha1"):
        return None
    canonical = canonicalize_body(body, signature.canonicalization[1])
    length = signature.tags.get("l", "")
    if length.isdigit():
        canonical = canonical[: int(length)]
    return base64.b64encode(hashlib.new(algorithm, canonical).digest()).decode()


@check(
    "auth.dkim",
    category=CAT,
    section="external",
    description="DKIM signatures: structure and body hash",
)
def dkim(ctx: MailContext) -> Iterator[F]:
    """DKIM signatures: structure, covered headers and body hash (verified offline)."""
    signatures = dkim_signatures(ctx)
    if not signatures:
        yield F(
            "auth.dkim.missing", S.MAJOR, "The message is not signed with DKIM",
            detail="DKIM is required by Gmail, Yahoo and Outlook.com for bulk senders and "
            "strongly weighs on every filter. Signatures added later by a relay are not seen here.",
            recommendation="Sign outgoing messages with DKIM (2048-bit RSA), with the domain of "
            "the From address.",
        )  # fmt: skip
        return
    for signature in signatures:
        yield from _check_signature(ctx, signature)


def _check_signature(ctx: MailContext, signature: DkimSignature) -> Iterator[F]:
    where = signature.label
    tags = signature.tags
    missing = [t for t in _REQUIRED_TAGS if not tags.get(t)]
    if missing or signature.duplicate_tags:
        problems = [f"missing tag(s): {', '.join(missing)}"] if missing else []
        if signature.duplicate_tags:
            problems.append(f"duplicate tag(s): {', '.join(signature.duplicate_tags)}")
        yield F(
            "auth.dkim.invalid", S.CRITICAL, "A DKIM signature is malformed",
            detail="; ".join(problems),
            recommendation="Fix the DKIM signer: v, a, d, s, h, bh and b are mandatory.",
            location=where,
        )  # fmt: skip
        return
    if tags["v"] != "1":
        yield F(
            "auth.dkim.invalid", S.CRITICAL, f"Unsupported DKIM version v={tags['v']}",
            recommendation="Use v=1.", location=where,
        )  # fmt: skip
    algorithm = tags["a"].lower()
    if algorithm == "rsa-sha1":
        yield F(
            "auth.dkim.weak_algorithm", S.MAJOR, "The DKIM signature uses rsa-sha1",
            detail="SHA-1 signatures are deprecated (RFC 8301) and receivers may ignore them.",
            recommendation="Sign with rsa-sha256 (or ed25519-sha256).",
            location=where,
        )  # fmt: skip
    elif algorithm not in ("rsa-sha256", "ed25519-sha256"):
        yield F(
            "auth.dkim.invalid", S.CRITICAL, f"Unknown DKIM algorithm a={tags['a']}",
            recommendation="Use rsa-sha256.", location=where,
        )  # fmt: skip
    signed = signature.signed_headers
    if "from" not in signed:
        yield F(
            "auth.dkim.from_not_signed", S.CRITICAL, "The From header is not signed by DKIM",
            detail="DKIM must sign From (RFC 6376 section 5.4); otherwise DMARC cannot use it.",
            recommendation="Add 'from' to the h= tag.", location=where,
        )  # fmt: skip
    unsigned = [h for h in RECOMMENDED_SIGNED if h not in signed and ctx.header_lines(h)]
    if unsigned and "from" in signed:
        yield F(
            "auth.dkim.headers_unsigned", S.MINOR,
            "Some important headers are not covered by the DKIM signature",
            detail="Not signed: " + ", ".join(unsigned),
            recommendation="Sign at least From, To, Subject, Date, Message-ID and MIME-Version.",
            location=where,
        )  # fmt: skip
    if "l" in tags:
        yield F(
            "auth.dkim.body_length_limit", S.MAJOR, "The DKIM signature uses the l= tag",
            detail="Anything can be appended to the message without breaking the signature, so "
            "receivers distrust it.",
            recommendation="Remove l= from the signature.", location=where,
        )  # fmt: skip
    if (
        signature.canonicalization != ("relaxed", "relaxed")
        and "simple" in signature.canonicalization
    ):
        yield F(
            "auth.dkim.simple_canonicalization", S.MINOR,
            "The DKIM signature uses 'simple' canonicalization",
            detail="Mail relays that rewrap headers or whitespace break such a signature.",
            recommendation="Use c=relaxed/relaxed.", location=where,
        )  # fmt: skip
    expiry = tags.get("x", "")
    if expiry.isdigit() and int(expiry) < (ctx.received_at or ctx.now):
        yield F(
            "auth.dkim.expired", S.CRITICAL, "The DKIM signature has expired (x= is in the past)",
            recommendation="Sign the message when it is sent, with a validity of a few days.",
            location=where,
        )  # fmt: skip
    expected = body_hash(ctx.body_bytes, signature)
    if expected is not None and expected.rstrip("=") != tags["bh"].rstrip("="):
        yield F(
            "auth.dkim.body_hash_mismatch", S.CRITICAL,
            "The body hash of the DKIM signature does not match the message",
            detail="The body was modified after signing (or the signer hashed something else), "
            "so the signature will fail at the destination.",
            recommendation="Sign the final message, after every transformation of its body.",
            location=where,
        )  # fmt: skip


@check(
    "auth.alignment",
    category=CAT,
    section="external",
    description="DMARC alignment of SPF and DKIM",
)
def alignment(ctx: MailContext) -> Iterator[F]:
    """Whether DMARC could pass: the From domain must align with DKIM's d= or the envelope."""
    from_domain = ctx.from_domain
    if not from_domain:
        return
    dkim_aligned = any(
        domains_aligned(s.domain, from_domain)
        for s in dkim_signatures(ctx)
        if not [t for t in _REQUIRED_TAGS if not s.tags.get(t)]
    )
    spf_aligned = bool(ctx.envelope_domain) and domains_aligned(ctx.envelope_domain, from_domain)
    if dkim_aligned:
        return
    if spf_aligned:
        yield F(
            "auth.alignment.spf_only", S.MINOR, "Only SPF aligns with the From domain",
            detail=f"The envelope sender ({ctx.envelope_domain}) matches {from_domain}, but "
            "there is no aligned DKIM signature: forwarding breaks SPF and with it DMARC.",
            recommendation=f"Add a DKIM signature with d={from_domain}.",
        )  # fmt: skip
        return
    yield F(
        "auth.alignment.none", S.CRITICAL, "Neither DKIM nor SPF aligns with the From domain",
        detail=f"From domain: {from_domain}. Envelope sender domain: "
        f"{ctx.envelope_domain or '(none)'}. DKIM domains: "
        f"{', '.join(s.domain for s in dkim_signatures(ctx)) or '(none)'}. DMARC cannot pass.",
        recommendation=f"Sign with DKIM using d={from_domain} (or a sub-domain), and/or use an "
        f"envelope sender on {from_domain}.",
    )  # fmt: skip
