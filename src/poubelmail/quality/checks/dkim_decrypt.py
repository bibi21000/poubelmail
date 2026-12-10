"""EXPERIMENTAL: decrypt the DKIM signatures and check that everything needed was signed.

``auth.dkim`` reads the signature header and compares the body hash. This check goes further,
like a receiving server does, with nothing but the message and the public key in DNS:

1. it rebuilds the data that was signed (the canonicalized headers listed in ``h=``, taken from
   the bottom up, then the ``DKIM-Signature`` header itself with an empty ``b=``) and hashes it;
2. it decodes ``b=`` and ``bh=`` and checks that they have the size of what they should hold;
3. it fetches the public key (``<selector>._domainkey.<domain>``, needs DNS), checks the key
   record (revoked, wrong algorithm, restricted hash or service, strict identity);
4. it **decrypts** the signature with the public key (RSA: ``signature ^ e mod n``, then the
   PKCS#1 v1.5 padding and the ``DigestInfo``; Ed25519: the RFC 8032 verification, in pure
   Python) and compares the hash found inside with the hash it computed;
5. whether or not the key is available, it checks that the signature covers what it should
   (over-signing of From, MIME headers, ``List-Unsubscribe``, identity headers, a timestamp...).

Findings are ``dkim.decrypt.*``. Everything is offline except the key lookup.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass

from poubelmail.quality.checks.auth import DkimSignature, dkim_signatures
from poubelmail.quality.context import MailContext
from poubelmail.quality.dns import DnsLookupError
from poubelmail.quality.model import Finding as F
from poubelmail.quality.model import Severity as S
from poubelmail.quality.registry import SECTION_EXPERIMENTAL, check

CAT = "authentication"
#: ASN.1 ``DigestInfo`` prefixes of PKCS#1 v1.5 (RFC 8017 section 9.2).
_DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
}
_DIGEST_SIZE = {"sha256": 32, "sha1": 20}
_RSA_OID = bytes.fromhex("2a864886f70d010101")
#: Headers that change what a message means when they can be altered after signing.
_MIME_HEADERS = ("content-type", "content-transfer-encoding")
_IDENTITY_HEADERS = ("reply-to", "sender", "cc", "in-reply-to", "references")
_OVERSIGN = ("from", "to", "subject", "date")
_WSP = re.compile(rb"[ \t]+")


# ---------------------------------------------------------------------------- canonicalization


def header_fields(block: bytes) -> list[bytes]:
    """The header fields of ``block`` as written (folded lines kept, CRLF line ends)."""
    text = re.sub(rb"\r?\n", b"\r\n", block)
    fields: list[bytes] = []
    for line in text.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and fields:
            fields[-1] += b"\r\n" + line
        elif line:
            fields.append(line)
    return fields


def field_name(field: bytes) -> str:
    return field.partition(b":")[0].strip().decode("latin-1").lower()


def canonical_header(field: bytes, method: str) -> bytes:
    """RFC 6376 section 3.4.1 (simple) and 3.4.2 (relaxed), without the final CRLF."""
    if method != "relaxed":
        return field
    name, _, value = field.partition(b":")
    value = re.sub(rb"\r\n(?=[ \t])", b"", value)
    value = _WSP.sub(b" ", value).strip(b" ")
    return name.strip().lower() + b":" + value


def signed_header_data(ctx: MailContext, signature: DkimSignature, index: int) -> bytes | None:
    """The bytes the signer hashed: the signed headers, then the signature without ``b=``."""
    fields = header_fields(ctx.header_bytes)
    own = [f for f in fields if field_name(f) == "dkim-signature"]
    if index >= len(own):  # pragma: no cover - the signatures come from the same headers
        return None
    method = signature.canonicalization[0]
    used: dict[str, int] = {}
    data = b""
    for name in signature.signed_headers:
        instances = [f for f in fields if field_name(f) == name]
        taken = used.get(name, 0)
        if taken < len(instances):  # bottom-up; a header that is absent signs as nothing
            data += canonical_header(instances[-1 - taken], method) + b"\r\n"
            used[name] = taken + 1
    stripped = re.sub(rb"(?<=[;:\s])(b[ \t\r\n]*=)[^;]*", rb"\1", own[index], count=1)
    return data + canonical_header(stripped, method)


# ---------------------------------------------------------------------------- DER and RSA


def _der_item(data: bytes, pos: int) -> tuple[int, int, int]:
    """``(tag, start, end)`` of the item at ``pos``; raises ``ValueError`` if it is malformed."""
    if pos + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise ValueError("truncated DER")
    return tag, pos, pos + length


def parse_rsa_public_key(der: bytes) -> tuple[int, int]:
    """``(n, e)`` from a SubjectPublicKeyInfo, or from a bare PKCS#1 ``RSAPublicKey``."""
    tag, start, _ = _der_item(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER sequence")
    inner_tag, inner_start, inner_end = _der_item(der, start)
    if inner_tag == 0x30:  # SubjectPublicKeyInfo: { AlgorithmIdentifier, BIT STRING }
        oid_tag, oid_start, oid_end = _der_item(der, inner_start)
        if oid_tag != 0x06 or der[oid_start:oid_end] != _RSA_OID:
            raise ValueError("not an RSA key")
        bit_tag, bit_start, bit_end = _der_item(der, inner_end)
        if bit_tag != 0x03 or der[bit_start] != 0:
            raise ValueError("bad public key bit string")
        return parse_rsa_public_key(der[bit_start + 1 : bit_end])
    if inner_tag != 0x02:
        raise ValueError("unexpected DER structure")
    n_start, n_end = inner_start, inner_end
    e_tag, e_start, e_end = _der_item(der, n_end)
    if e_tag != 0x02:
        raise ValueError("unexpected DER structure")
    n = int.from_bytes(der[n_start:n_end], "big")
    e = int.from_bytes(der[e_start:e_end], "big")
    if n < 3 or e < 3:
        raise ValueError("invalid RSA key")
    return n, e


@dataclass
class Decryption:
    """What the public key gives back from a signature."""

    #: ``ok`` (hash found and equal), ``mismatch`` (valid structure, other hash), ``garbage``
    #: (not a PKCS#1 v1.5 block: another key signed it), ``length`` (wrong size for the key).
    status: str
    found: bytes = b""


def rsa_decrypt(n: int, e: int, signature: bytes, algorithm: str, expected: bytes) -> Decryption:
    """Decrypt an RSASSA-PKCS1-v1_5 signature and compare the hash it holds with ``expected``."""
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        return Decryption("length")
    value = int.from_bytes(signature, "big")
    if value >= n:
        return Decryption("garbage")
    block = pow(value, e, n).to_bytes(size, "big")
    prefix = _DIGEST_INFO[algorithm]
    if block[:2] != b"\x00\x01":
        return Decryption("garbage")
    separator = block.find(b"\x00", 2)
    padding = block[2:separator] if separator > 0 else b""
    if separator < 10 or padding.strip(b"\xff"):
        return Decryption("garbage")
    info = block[separator + 1 :]
    if not info.startswith(prefix) or len(info) != len(prefix) + _DIGEST_SIZE[algorithm]:
        return Decryption("garbage")
    found = info[len(prefix) :]
    return Decryption("ok" if found == expected else "mismatch", found)


# ---------------------------------------------------------------------------- Ed25519 (RFC 8032)

_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if (x & 1) != sign else x


def _add(a: tuple[int, int, int, int], b: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    aa = (a[1] - a[0]) * (b[1] - b[0]) % _P
    bb = (a[1] + a[0]) * (b[1] + b[0]) % _P
    cc = 2 * a[3] * b[3] * _D % _P
    dd = 2 * a[2] * b[2] % _P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = _recover_x(_BASE_Y, 0) or 0
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """Ed25519 signature verification (RFC 8032 section 5.1.7)."""
    if len(public) != 32 or len(signature) != 64:
        return False
    key = _decompress(public)
    commitment = _decompress(signature[:32])
    s = int.from_bytes(signature[32:], "little")
    if key is None or commitment is None or s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _Q
    left = _mul(s, _BASE)
    right = _add(commitment, _mul(h, key))
    return (left[0] * right[2] - right[0] * left[2]) % _P == 0 and (
        left[1] * right[2] - right[1] * left[2]
    ) % _P == 0


# ---------------------------------------------------------------------------- the check


def _b64(value: str) -> bytes | None:
    """Strict base64 (with its padding) or ``None``."""
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _record_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for item in record.replace("\n", "").split(";"):
        name, sep, value = item.partition("=")
        if sep and name.strip().lower() not in tags:
            tags[name.strip().lower()] = (
                re.sub(r"\s+", "", value) if name.strip() == "p" else value.strip()
            )
    return tags


def _in_domain(identity: str, domain: str) -> bool:
    host = identity.rpartition("@")[2].lower()
    return host == domain or host.endswith("." + domain)


@check(
    "dkim.decrypt",
    category=CAT,
    section=SECTION_EXPERIMENTAL,
    description="Decrypts the DKIM signatures with the public key and checks what they cover",
)
def dkim_decrypt(ctx: MailContext) -> Iterator[F]:
    """Decrypt the DKIM signatures and check that everything needed was signed."""
    for index, signature in enumerate(dkim_signatures(ctx)):
        if any(not signature.tags.get(t) for t in ("a", "d", "s", "h", "bh", "b")):
            continue  # malformed: auth.dkim says so
        yield from _coverage(ctx, signature)
        yield from _decrypt(ctx, signature, index)


def _coverage(ctx: MailContext, signature: DkimSignature) -> Iterator[F]:
    """Is everything that matters covered by the signature?"""
    where = signature.label
    tags = signature.tags
    signed = signature.signed_headers
    present = {h.name.lower() for h in ctx.headers}

    identity = tags.get("i", "")
    if identity and not _in_domain(identity, signature.domain):
        yield F(
            "dkim.decrypt.identity_outside_domain", S.CRITICAL,
            f"The signing identity i={identity} is not in the domain d={signature.domain}",
            detail="RFC 6376 section 3.5: the domain of i= must be d= or one of its sub-domains. "
            "Receivers reject such a signature.",
            recommendation="Remove i= or use an identity of the signing domain.", location=where,
        )  # fmt: skip

    if "from" in signed:
        oversigned = [h for h in _OVERSIGN if h in present and signed.count(h) < 2]
        if oversigned:
            yield F(
                "dkim.decrypt.not_oversigned", S.INFO,
                "Headers can still be added after signing (no over-signing)",
                detail="Each of these headers is signed once: "
                + ", ".join(oversigned)
                + ". A relay can add a second copy that mail clients display instead of the "
                "signed one, and the signature stays valid.",
                recommendation="List each of them twice in h= (over-signing), at least From.",
                location=where,
            )  # fmt: skip

    mime = [h for h in _MIME_HEADERS if h in present and h not in signed]
    if mime:
        yield F(
            "dkim.decrypt.mime_unsigned", S.INFO,
            "The MIME headers are not covered by the signature",
            detail="Not signed: " + ", ".join(mime) + ". They decide how the body is decoded and "
            "displayed: changing them changes the message without breaking the signature.",
            recommendation="Sign content-type and content-transfer-encoding.", location=where,
        )  # fmt: skip

    identity_unsigned = [h for h in _IDENTITY_HEADERS if h in present and h not in signed]
    if identity_unsigned:
        yield F(
            "dkim.decrypt.identity_headers_unsigned", S.MINOR,
            "Reply and threading headers are not covered by the signature",
            detail="Not signed: " + ", ".join(identity_unsigned) + ". Reply-To in particular can "
            "be replaced to redirect the answers of the recipient.",
            recommendation="Sign Reply-To, Sender, Cc, In-Reply-To and References when present.",
            location=where,
        )  # fmt: skip

    one_click = [h for h in ("list-unsubscribe", "list-unsubscribe-post") if h in present]
    unsigned_list = [h for h in one_click if h not in signed]
    if unsigned_list:
        yield F(
            "dkim.decrypt.unsubscribe_unsigned", S.MAJOR,
            "The List-Unsubscribe headers are not covered by the signature",
            detail="Not signed: " + ", ".join(unsigned_list) + ". RFC 8058 requires both "
            "headers to be signed for one-click unsubscribe, and Gmail and Yahoo check it.",
            recommendation="Add list-unsubscribe and list-unsubscribe-post to h=.", location=where,
        )  # fmt: skip

    if "t" not in tags:
        yield F(
            "dkim.decrypt.no_timestamp", S.INFO, "The signature has no creation time (t=)",
            detail="Without t= a receiver cannot tell how old the signature is, and a captured "
            "message can be replayed for ever.",
            recommendation="Add t=<unix time> and an expiry x= of a few days.", location=where,
        )  # fmt: skip


def _decrypt(ctx: MailContext, signature: DkimSignature, index: int) -> Iterator[F]:
    where = signature.label
    tags = signature.tags
    algorithm = tags["a"].lower()
    kind, _, hash_name = algorithm.partition("-")
    if kind not in ("rsa", "ed25519") or hash_name not in _DIGEST_SIZE:
        return  # auth.dkim reports an unknown algorithm

    # 1. the values the signer wrote
    digest_bytes = _b64(tags["bh"])
    sig_bytes = _b64(tags["b"])
    problems = []
    if digest_bytes is None:
        problems.append("bh= is not valid base64")
    elif len(digest_bytes) != _DIGEST_SIZE[hash_name]:
        problems.append(
            f"bh= holds {len(digest_bytes)} bytes, a {hash_name} digest has "
            f"{_DIGEST_SIZE[hash_name]}"
        )
    if sig_bytes is None:
        problems.append("b= is not valid base64")
    elif kind == "ed25519" and len(sig_bytes) != 64:
        problems.append(f"b= holds {len(sig_bytes)} bytes, an Ed25519 signature has 64")
    if problems:
        yield F(
            "dkim.decrypt.undecodable", S.CRITICAL,
            "The values of the DKIM signature cannot be decoded",
            detail="; ".join(problems),
            recommendation="Fix the signer: b= and bh= are base64 (with padding) of the "
            "signature and of the body hash.",
            location=where,
        )  # fmt: skip
        return
    assert sig_bytes is not None

    # 2. the signed data
    data = signed_header_data(ctx, signature, index)
    if data is None:  # pragma: no cover
        return
    computed = hashlib.new(hash_name, data).digest()
    missing = [h for h in dict.fromkeys(signature.signed_headers) if not _count(ctx, h)]

    # 3. the public key
    resolver = ctx.dns
    if resolver is None:
        yield F(
            "dkim.decrypt.key_unavailable", S.INFO,
            "The DKIM signature was not decrypted (no DNS)",
            detail="The public key is in DNS: run the analysis with DNS enabled to decrypt the "
            "signature. The coverage of the signature was checked anyway.",
            recommendation="Enable the DNS checks (?dns=1 or --quality-dns).", location=where,
        )  # fmt: skip
        return
    name = f"{signature.selector}._domainkey.{signature.domain}"
    try:
        records = [r for r in resolver.txt(name) if "p=" in r.replace(" ", "")]
    except DnsLookupError as exc:
        yield F(
            "dkim.decrypt.key_lookup_failed", S.MINOR, "The DKIM key could not be fetched",
            detail=f"{name}: {exc}", location=name,
        )  # fmt: skip
        return
    if not records:
        yield F(
            "dkim.decrypt.key_missing", S.CRITICAL,
            f"No DKIM key at {name}: nothing to decrypt with",
            detail="A receiver cannot verify the signature: it counts as a failure.",
            recommendation="Publish the public key as a TXT record at that name.", location=name,
        )  # fmt: skip
        return
    record = _record_tags(records[0])
    yield from _key_record(signature, record, name, kind, hash_name)
    if not record.get("p"):
        return  # revoked, said above

    key = _b64(record["p"] + "=" * (-len(record["p"]) % 4))
    if key is None:
        yield F(
            "dkim.decrypt.key_invalid", S.CRITICAL, f"The DKIM key at {name} is not valid base64",
            recommendation="Republish the key (p= is the base64 of the public key).",
            location=name,
        )  # fmt: skip
        return

    # 4. decrypt
    if kind == "rsa":
        try:
            n, e = parse_rsa_public_key(key)
        except ValueError as exc:
            yield F(
                "dkim.decrypt.key_invalid", S.CRITICAL,
                f"The DKIM key at {name} cannot be read as an RSA key",
                detail=str(exc),
                recommendation="Publish the SubjectPublicKeyInfo of an RSA key.", location=name,
            )  # fmt: skip
            return
        result = rsa_decrypt(n, e, sig_bytes, hash_name, computed)
        bits = n.bit_length()
        if result.status == "length":
            yield F(
                "dkim.decrypt.signature_size", S.CRITICAL,
                f"The signature ({len(sig_bytes) * 8} bits) does not fit the {bits}-bit key",
                detail="The key published in DNS is not the key that signed the message "
                "(a rotated or wrong selector).",
                recommendation="Publish the public key of the private key that signs.",
                location=where,
            )  # fmt: skip
            return
        ok = result.status == "ok"
        description = f"RSA {bits} bits, {algorithm}"
    else:
        ok = ed25519_verify(key, computed, sig_bytes)
        result = Decryption("ok" if ok else "mismatch")
        description = f"Ed25519, {algorithm}"
    if ok:
        yield F(
            "dkim.decrypt.verified", S.INFO, "The DKIM signature decrypts and matches the headers",
            detail=f"{description}: the hash inside the signature is the hash of the "
            f"{len(signature.signed_headers)} signed header(s).",
            location=where,
        )  # fmt: skip
        return
    yield _bad_signature(signature, result, computed, missing, description)


def _count(ctx: MailContext, name: str) -> int:
    return len(ctx.header_lines(name))


def _bad_signature(
    signature: DkimSignature,
    result: Decryption,
    computed: bytes,
    missing: list[str],
    description: str,
) -> F:
    if result.status == "garbage":
        why = (
            "The signature does not decrypt to a valid PKCS#1 block with the published key: it "
            "was not made with the private key of this selector."
        )
        advice = "Check that the selector and the private key of the signer match the DNS record."
    elif result.found:
        why = (
            f"The signature decrypts to the hash {result.found.hex()[:16]}..., the signed headers "
            f"hash to {computed.hex()[:16]}...: the headers or the signature header were "
            "modified after signing (or the signer hashed other data)."
        )
        advice = (
            "Sign the final message; make sure no relay rewrites the signed headers "
            "(prefer c=relaxed/relaxed)."
        )
    else:
        why = "The Ed25519 verification of the header hash failed."
        advice = "Check the key and the signed data of the signer."
    if missing:
        why += f" Listed in h= but absent from the message: {', '.join(missing)}."
    return F(
        "dkim.decrypt.bad_signature", S.CRITICAL, "The DKIM signature does not verify",
        detail=f"{description}. {why}",
        recommendation=advice, location=signature.label,
    )  # fmt: skip


def _key_record(
    signature: DkimSignature, record: dict[str, str], name: str, kind: str, hash_name: str
) -> Iterator[F]:
    if not record.get("p"):
        yield F(
            "dkim.decrypt.key_revoked", S.CRITICAL, f"The DKIM key at {name} is revoked (empty p=)",
            detail="Nothing can be decrypted: the signer retired this key.",
            recommendation="Sign with another selector.", location=name,
        )  # fmt: skip
        return
    version = record.get("v", "DKIM1")
    if version != "DKIM1":
        yield F(
            "dkim.decrypt.key_version", S.MAJOR, f"The DKIM key record has v={version}",
            recommendation="Use v=DKIM1 (or omit v).", location=name,
        )  # fmt: skip
    published = record.get("k", "rsa").lower()
    if published != kind:
        yield F(
            "dkim.decrypt.key_type_mismatch", S.CRITICAL,
            f"The signature is {kind} but the key at {name} is k={published}",
            recommendation="Publish a key of the type that signs (k=rsa or k=ed25519).",
            location=name,
        )  # fmt: skip
    allowed = [h.strip().lower() for h in record.get("h", "").split(":") if h.strip()]
    if allowed and hash_name not in allowed:
        yield F(
            "dkim.decrypt.hash_not_allowed", S.CRITICAL,
            f"The key at {name} only allows h={':'.join(allowed)}, the signature uses {hash_name}",
            recommendation="Sign with an allowed hash, or lift the restriction.", location=name,
        )  # fmt: skip
    services = [s.strip().lower() for s in record.get("s", "*").split(":") if s.strip()]
    if services and "*" not in services and "email" not in services:
        yield F(
            "dkim.decrypt.service_not_email", S.CRITICAL,
            f"The key at {name} is not for e-mail (s={':'.join(services)})",
            recommendation="Use s=* or s=email.", location=name,
        )  # fmt: skip
    flags = [f.strip().lower() for f in record.get("t", "").split(":") if f.strip()]
    identity = signature.tags.get("i", "")
    if "s" in flags and identity and identity.rpartition("@")[2].lower() != signature.domain:
        yield F(
            "dkim.decrypt.strict_identity", S.CRITICAL,
            f"The key at {name} is strict (t=s) but i= is not exactly d=",
            detail="With t=s the identity must be in the signing domain itself, not in a "
            "sub-domain.",
            recommendation="Remove i= or the t=s flag.", location=name,
        )  # fmt: skip
