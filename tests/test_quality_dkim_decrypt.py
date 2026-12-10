"""``dkim.decrypt`` (experimental): the DKIM signatures are decrypted with the public key.

The messages are signed by dkimpy, an independent implementation, so that the canonicalization
and the signature checks are verified against something other than themselves.
"""

from __future__ import annotations

import base64
import hashlib
import re

import pytest

from poubelmail.quality import QualitySettings, analyze, default_registry
from poubelmail.quality.checks import dkim_decrypt as dd
from poubelmail.quality.dns import DnsLookupError
from quality_helpers import DOMAIN, codes, make, run, to_bytes

dkim = pytest.importorskip("dkim")
rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")

ALL_HEADERS = [b"from", b"to", b"subject", b"date", b"message-id", b"mime-version"]


class Dns:
    """A resolver that knows one TXT record."""

    def __init__(self, record: str | list[str] | None = None, error: bool = False):
        self.records = [record] if isinstance(record, str) else (record or [])
        self.error = error
        self.names: list[str] = []

    def txt(self, name):
        self.names.append(name)
        if self.error:
            raise DnsLookupError("timeout")
        return self.records if "_domainkey" in name else []

    def mx(self, name):
        return ["mx.test"]

    def addresses(self, name):
        return ["192.0.2.1"]

    def ptr(self, ip):
        return []


def rsa_key(bits: int = 2048):
    key = rsa.generate_private_key(65537, bits)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    public = key.public_key()
    spki = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pkcs1 = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
    return pem, base64.b64encode(spki).decode(), base64.b64encode(pkcs1).decode()


@pytest.fixture(scope="module")
def key():
    return rsa_key()


@pytest.fixture(scope="module")
def other_key():
    return rsa_key()


def sign(raw: bytes, key, *, canonicalize=(b"relaxed", b"relaxed"), headers=None, **kwargs):
    signature = dkim.sign(
        raw,
        b"s1",
        DOMAIN.encode(),
        key[0],
        canonicalize=canonicalize,
        include_headers=headers or ALL_HEADERS,
        **kwargs,
    )
    return signature + raw


def record(key, extra: str = "") -> str:
    return f"v=DKIM1; k=rsa; p={key[1]}{extra}"


def decrypt_codes(raw: bytes, resolver=None, **kwargs) -> set[str]:
    return {c for c in codes(run(raw, dns=resolver, **kwargs)) if c.startswith("dkim.decrypt")}


def b_value(raw: bytes) -> str:
    """The (unfolded) value of the ``b=`` tag of the first signature."""
    text = raw.decode().split("\r\n\r\n")[0]
    match = re.search(r"\sb=([^;]*?)(?:\r\n(?!\s)|$)", text, re.S)
    assert match
    return re.sub(r"\s+", "", match.group(1))


def replace_b(raw: bytes, new: str) -> bytes:
    """``raw`` with another value for the ``b=`` tag of its first signature."""
    head, sep, body = raw.decode().partition("\r\n\r\n")
    head = re.sub(
        r"(\sb=)(.*?)(\r\n(?!\s)|$)",
        lambda m: m.group(1) + new + m.group(3),
        head,
        count=1,
        flags=re.S,
    )
    return (head + sep + body).encode()


def message(**kwargs) -> bytes:
    return to_bytes(make(**kwargs))


# --------------------------------------------------------------------------- the signature


class TestDecryption:
    @pytest.mark.parametrize(
        "canonicalization",
        [(b"relaxed", b"relaxed"), (b"simple", b"simple"), (b"relaxed", b"simple")],
    )
    def test_a_valid_signature_is_verified(self, key, canonicalization):
        raw = sign(message(), key, canonicalize=canonicalization)
        found = decrypt_codes(raw, Dns(record(key)))
        assert "dkim.decrypt.verified" in found
        assert "dkim.decrypt.bad_signature" not in found

    def test_the_report_says_what_was_verified(self, key):
        report = run(sign(message(), key), dns=Dns(record(key)))
        finding = next(f for f in report.overall.findings if f.code == "dkim.decrypt.verified")
        assert finding.severity.label == "info"
        assert "RSA 2048 bits, rsa-sha256" in finding.detail
        assert finding.location == f"DKIM-Signature d={DOMAIN} s=s1"

    def test_sha1_signatures(self, key):
        raw = sign(message(), key, signature_algorithm=b"rsa-sha1")
        assert "dkim.decrypt.verified" in decrypt_codes(raw, Dns(record(key)))

    def test_folded_and_repeated_headers(self, key):
        extra = b"X-Tag: first value;\r\n\tfolded   value\r\nX-Tag: second   value\r\n"
        headers = [*ALL_HEADERS, b"x-tag", b"x-tag"]
        for canonicalization in ((b"simple", b"simple"), (b"relaxed", b"relaxed")):
            raw = sign(extra + message(), key, headers=headers, canonicalize=canonicalization)
            assert "dkim.decrypt.verified" in decrypt_codes(raw, Dns(record(key)))

    def test_lf_line_ends(self, key):
        signed = sign(message(), key)
        assert "dkim.decrypt.verified" in decrypt_codes(
            signed.replace(b"\r\n", b"\n"), Dns(record(key))
        )

    def test_a_signed_header_that_was_modified(self, key):
        raw = sign(message(), key).replace(b"Subject: Your order", b"Subject: YOUR order", 1)
        found = decrypt_codes(raw, Dns(record(key)))
        assert found >= {"dkim.decrypt.bad_signature"}
        assert "dkim.decrypt.verified" not in found
        report = run(raw, dns=Dns(record(key)))
        finding = next(f for f in report.overall.findings if f.code == "dkim.decrypt.bad_signature")
        assert finding.severity.label == "critical"
        assert "modified after signing" in finding.detail

    def test_the_signature_header_itself_is_signed(self, key):
        raw = sign(message(), key).replace(b"d=" + DOMAIN.encode(), b"d=Evil" + DOMAIN.encode(), 1)
        assert "dkim.decrypt.bad_signature" in decrypt_codes(raw, Dns(record(key)))

    def test_an_unsigned_header_may_change(self, key):
        raw = sign(message(), key, headers=[b"from", b"to"])
        raw = raw.replace(b"Subject: Your order", b"Subject: Another one", 1)
        assert "dkim.decrypt.verified" in decrypt_codes(raw, Dns(record(key)))

    def test_a_signature_by_another_key(self, key, other_key):
        raw = sign(message(), other_key)
        report = run(raw, dns=Dns(record(key)))
        finding = next(f for f in report.overall.findings if f.code == "dkim.decrypt.bad_signature")
        assert "not made with the private key" in finding.detail

    def test_a_key_of_another_size(self, key):
        small = rsa_key(1024)
        found = decrypt_codes(sign(message(), small), Dns(record(key)))
        assert "dkim.decrypt.signature_size" in found
        assert "dkim.decrypt.bad_signature" not in found

    def test_headers_listed_but_absent_are_reported_on_failure(self, key):
        raw = sign(message(), key, headers=[*ALL_HEADERS, b"x-absent"])
        raw = raw.replace(b"Subject: Your order", b"Subject: Tampered", 1)
        finding = next(
            f
            for f in run(raw, dns=Dns(record(key))).overall.findings
            if f.code == "dkim.decrypt.bad_signature"
        )
        assert "absent from the message: x-absent" in finding.detail

    def test_only_the_first_key_record_with_a_key_is_used(self, key):
        resolver = Dns(["v=spf1 -all", record(key)])
        assert "dkim.decrypt.verified" in decrypt_codes(sign(message(), key), resolver)
        assert f"s1._domainkey.{DOMAIN}" in resolver.names

    def test_the_public_key_may_be_a_bare_pkcs1_key(self, key):
        raw = sign(message(), key)
        assert "dkim.decrypt.verified" in decrypt_codes(raw, Dns(f"v=DKIM1; k=rsa; p={key[2]}"))

    def test_the_key_may_be_split_with_spaces(self, key):
        spaced = " ".join(key[1][i : i + 60] for i in range(0, len(key[1]), 60))
        assert "dkim.decrypt.verified" in decrypt_codes(
            sign(message(), key), Dns(f"v=DKIM1; k=rsa; p={spaced}")
        )

    def test_key_without_padding(self, key):
        assert "dkim.decrypt.verified" in decrypt_codes(
            sign(message(), key), Dns(f"k=rsa; p={key[1].rstrip('=')}")
        )


class TestWithoutTheKey:
    def test_no_dns(self, key):
        found = decrypt_codes(sign(message(), key))
        assert "dkim.decrypt.key_unavailable" in found
        assert not found & {"dkim.decrypt.verified", "dkim.decrypt.bad_signature"}

    def test_key_not_published(self, key):
        assert "dkim.decrypt.key_missing" in decrypt_codes(sign(message(), key), Dns())
        assert "dkim.decrypt.key_missing" in decrypt_codes(sign(message(), key), Dns("v=spf1"))

    def test_lookup_failure(self, key):
        found = decrypt_codes(sign(message(), key), Dns(error=True))
        assert "dkim.decrypt.key_lookup_failed" in found

    def test_no_signature_nothing_to_say(self):
        assert decrypt_codes(message(), Dns()) == set()


class TestKeyRecord:
    def codes_for(self, key, extra: str = "", **kwargs):
        raw = sign(message(), key, **kwargs)
        return decrypt_codes(raw, Dns(record(key, extra)))

    def test_revoked(self, key):
        raw = sign(message(), key)
        found = decrypt_codes(raw, Dns("v=DKIM1; k=rsa; p="))
        assert "dkim.decrypt.key_revoked" in found
        assert not found & {"dkim.decrypt.bad_signature", "dkim.decrypt.key_invalid"}

    def test_version(self, key):
        raw = sign(message(), key)
        assert "dkim.decrypt.key_version" in decrypt_codes(raw, Dns(f"v=DKIM2; p={key[1]}"))

    def test_key_type(self, key):
        raw = sign(message(), key)
        found = decrypt_codes(raw, Dns(f"v=DKIM1; k=ed25519; p={key[1]}"))
        assert "dkim.decrypt.key_type_mismatch" in found

    def test_hash_restriction(self, key):
        found = self.codes_for(key, "; h=sha1")
        assert "dkim.decrypt.hash_not_allowed" in found
        assert "dkim.decrypt.hash_not_allowed" not in self.codes_for(key, "; h=sha1:sha256")

    def test_service(self, key):
        assert "dkim.decrypt.service_not_email" in self.codes_for(key, "; s=other")
        assert "dkim.decrypt.service_not_email" not in self.codes_for(key, "; s=email")
        assert "dkim.decrypt.service_not_email" not in self.codes_for(key, "; s=*")

    def test_strict_identity(self, key):
        raw = sign(message(), key, identity=f"news@mail.{DOMAIN}".encode())
        found = decrypt_codes(raw, Dns(record(key, "; t=s")))
        assert "dkim.decrypt.strict_identity" in found
        assert "dkim.decrypt.strict_identity" not in decrypt_codes(raw, Dns(record(key)))

    def test_strict_identity_in_the_domain_itself_is_fine(self, key):
        raw = sign(message(), key, identity=f"news@{DOMAIN}".encode())
        assert "dkim.decrypt.strict_identity" not in decrypt_codes(raw, Dns(record(key, "; t=s")))

    def test_invalid_base64(self, key):
        raw = sign(message(), key)
        assert "dkim.decrypt.key_invalid" in decrypt_codes(raw, Dns("k=rsa; p=!!!notbase64"))

    @pytest.mark.parametrize(
        "der",
        [
            b"\x30",
            b"\x04\x01\x00",
            b"\x30\x80",
            b"\x30\x00",
            b"\x30\x05\x30\x03\x06\x01",
            bytes.fromhex("300d300906072a8648ce3d0201050003020000"),  # not rsaEncryption
            bytes.fromhex("3013300d06092a864886f70d01010105000302 0102".replace(" ", "")),  # bits
            bytes.fromhex("30060201030401 00".replace(" ", "")),  # e is not an integer
            bytes.fromhex("3003040100"),
            bytes.fromhex("3006020103020100"),  # e is too small
        ],
    )
    def test_undecodable_keys(self, key, der):
        raw = sign(message(), key)
        encoded = base64.b64encode(der).decode()
        assert "dkim.decrypt.key_invalid" in decrypt_codes(raw, Dns(f"k=rsa; p={encoded}"))

    def test_the_first_tag_wins_in_a_record(self, key):
        raw = sign(message(), key)
        resolver = Dns(f"v=DKIM1; k=rsa; p={key[1]}; p=AAAA; k=ed25519")
        assert "dkim.decrypt.verified" in decrypt_codes(raw, resolver)

    def test_an_ed25519_key_published_as_rsa(self, key):
        pub = ed25519.Ed25519PrivateKey.generate().public_key()
        spki = pub.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        encoded = base64.b64encode(spki).decode()
        found = decrypt_codes(sign(message(), key), Dns(f"k=rsa; p={encoded}"))
        assert "dkim.decrypt.key_invalid" in found


class TestSignatureValues:
    def corrupt(self, key, old: str, new: str) -> bytes:
        raw = sign(message(), key).decode()
        assert old in raw
        return raw.replace(old, new, 1).encode()

    def test_body_hash_of_the_wrong_size(self, key):
        raw = sign(message(), key).decode()
        bh = raw.split("bh=")[1].split(";")[0].strip()
        assert "dkim.decrypt.undecodable" in decrypt_codes(
            raw.replace(bh, base64.b64encode(b"short").decode()).encode(), Dns(record(key))
        )

    def test_values_that_are_not_base64(self, key):
        raw = sign(message(), key).decode()
        bh = raw.split("bh=")[1].split(";")[0].strip()
        broken = raw.replace(bh, "!!!").encode()
        found = decrypt_codes(broken, Dns(record(key)))
        assert "dkim.decrypt.undecodable" in found
        assert not found & {"dkim.decrypt.verified", "dkim.decrypt.bad_signature"}

    def test_signature_not_base64(self, key):
        changed = replace_b(sign(message(), key), "!!!notbase64")
        assert "dkim.decrypt.undecodable" in decrypt_codes(changed, Dns(record(key)))

    def test_malformed_or_unknown_signatures_are_left_to_auth_dkim(self, key):
        raw = sign(message(), key).decode()
        resolver = Dns(record(key))
        assert decrypt_codes(raw.replace("bh=", "xx=").encode(), resolver) == set()
        for algorithm in ("foo-sha256", "rsa-md5", "rsa-sha512"):
            changed = raw.replace("rsa-sha256", algorithm).encode()
            found = decrypt_codes(changed, resolver)
            # nothing is decrypted; only what the signature covers is still checked
            assert found <= {"dkim.decrypt.not_oversigned", "dkim.decrypt.mime_unsigned"}


# --------------------------------------------------------------------------- Ed25519


@pytest.fixture(scope="module")
def ed_key():
    nacl = pytest.importorskip("nacl.signing")
    seed = nacl.SigningKey.generate()
    return base64.b64encode(bytes(seed)), base64.b64encode(bytes(seed.verify_key)).decode()


class TestEd25519:
    def signed(self, ed_key, **kwargs) -> bytes:
        return sign(
            message(),
            (ed_key[0], ""),
            signature_algorithm=b"ed25519-sha256",
            **kwargs,
        )

    def test_valid(self, ed_key):
        raw = self.signed(ed_key)
        found = decrypt_codes(raw, Dns(f"v=DKIM1; k=ed25519; p={ed_key[1]}"))
        assert "dkim.decrypt.verified" in found
        report = run(raw, dns=Dns(f"v=DKIM1; k=ed25519; p={ed_key[1]}"))
        finding = next(f for f in report.overall.findings if f.code == "dkim.decrypt.verified")
        assert "Ed25519" in finding.detail

    def test_tampered(self, ed_key):
        raw = self.signed(ed_key).replace(b"Subject: Your order", b"Subject: Not yours", 1)
        found = decrypt_codes(raw, Dns(f"v=DKIM1; k=ed25519; p={ed_key[1]}"))
        assert "dkim.decrypt.bad_signature" in found

    def test_another_key(self, ed_key):
        other = ed25519.Ed25519PrivateKey.generate().public_key()
        raw_key = other.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        found = decrypt_codes(
            self.signed(ed_key), Dns(f"k=ed25519; p={base64.b64encode(raw_key).decode()}")
        )
        assert "dkim.decrypt.bad_signature" in found

    def test_signature_of_the_wrong_size(self, ed_key):
        short = base64.b64encode(b"x" * 10).decode()
        changed = replace_b(self.signed(ed_key), short)
        found = decrypt_codes(changed, Dns(f"k=ed25519; p={ed_key[1]}"))
        assert "dkim.decrypt.undecodable" in found

    def test_the_primitive_against_cryptography(self):
        private = ed25519.Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        for message_ in (b"", b"abc", b"x" * 1000):
            signature = private.sign(message_)
            assert dd.ed25519_verify(public, message_, signature)
            assert not dd.ed25519_verify(public, message_ + b"!", signature)

    def test_rfc8032_vector(self):
        public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        assert dd.ed25519_verify(public, b"", signature)

    def test_invalid_inputs(self):
        private = ed25519.Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        signature = private.sign(b"m")
        assert not dd.ed25519_verify(public[:31], b"m", signature)
        assert not dd.ed25519_verify(public, b"m", signature[:63])
        big_s = signature[:32] + (dd._Q).to_bytes(32, "little")
        assert not dd.ed25519_verify(public, b"m", big_s)
        off_curve = (2).to_bytes(32, "little")  # y=2 has no x
        assert not dd.ed25519_verify(off_curve, b"m", signature)
        assert not dd.ed25519_verify(public, b"m", off_curve + signature[32:])
        too_big_y = (dd._P).to_bytes(32, "little")
        assert not dd.ed25519_verify(too_big_y, b"m", signature)

    def test_x_zero_with_sign_bit(self):
        # y=1 is the neutral element (x=0): with the sign bit set it is not a valid encoding.
        assert dd._decompress((1 | (1 << 255)).to_bytes(32, "little")) is None
        assert dd._decompress((1).to_bytes(32, "little")) == (0, 1, 1, 0)
        assert dd._decompress(b"short") is None


# --------------------------------------------------------------------------- RSA primitives


class TestRsaDecrypt:
    @staticmethod
    def sign_block(private, block: bytes) -> bytes:
        numbers = private.private_numbers()
        n = numbers.public_numbers.n
        size = (n.bit_length() + 7) // 8
        value = pow(int.from_bytes(block, "big"), numbers.d, n)
        return value.to_bytes(size, "big")

    @pytest.fixture(scope="class")
    def private(self):
        return rsa.generate_private_key(65537, 1024)

    def block(self, private, info: bytes, *, padding=b"\xff" * 100, sep=b"\x00", head=b"\x00\x01"):
        size = (private.private_numbers().public_numbers.n.bit_length() + 7) // 8
        body = head + padding + sep + info
        return body.rjust(size, b"\x00")[:size] if len(body) <= size else body[:size]

    def test_structures(self, private):
        public = private.private_numbers().public_numbers
        digest = hashlib.sha256(b"data").digest()
        info = dd._DIGEST_INFO["sha256"] + digest
        size = (public.n.bit_length() + 7) // 8
        good = b"\x00\x01" + b"\xff" * (size - 3 - len(info)) + b"\x00" + info
        sig = self.sign_block(private, good)
        assert dd.rsa_decrypt(public.n, public.e, sig, "sha256", digest).status == "ok"
        other = dd.rsa_decrypt(public.n, public.e, sig, "sha256", b"x" * 32)
        assert (other.status, other.found) == ("mismatch", digest)
        assert dd.rsa_decrypt(public.n, public.e, sig[:-1], "sha256", digest).status == "length"
        too_big = (public.n + 1).to_bytes(size, "big")
        assert dd.rsa_decrypt(public.n, public.e, too_big, "sha256", digest).status == "garbage"
        bad = {
            "not a block type 1": b"\x00\x02" + b"\xff" * (size - 3 - len(info)) + b"\x00" + info,
            "short padding": b"\x00\x01" + b"\xff" * 4 + b"\x00" + info,
            "padding with other bytes": b"\x00\x01"
            + b"\xff" * 20
            + b"\x01"
            + b"\xff" * (size - 24 - len(info))
            + b"\x00"
            + info,
            "other digest info": b"\x00\x01"
            + b"\xff" * (size - 3 - len(info))
            + b"\x00"
            + b"\x01"
            + info[1:],
            "no separator": b"\x00\x01" + b"\xff" * (size - 2),
        }
        for name, block in bad.items():
            block = block.rjust(size, b"\x00")
            signature = self.sign_block(private, block)
            result = dd.rsa_decrypt(public.n, public.e, signature, "sha256", digest)
            assert result.status == "garbage", name


# --------------------------------------------------------------------------- what is signed


class TestCoverage:
    def found(self, key, headers, raw_msg=None, **kwargs):
        raw = sign(raw_msg or message(), key, headers=headers, **kwargs)
        return decrypt_codes(raw)  # offline: the coverage does not need the key

    def test_fully_signed_message(self, key):
        headers = [b"from", b"from", b"to", b"to", b"subject", b"subject", b"date", b"date"]
        headers += [b"message-id", b"mime-version", b"content-type", b"content-transfer-encoding"]
        found = self.found(key, headers)
        assert found == {"dkim.decrypt.key_unavailable"}

    def test_over_signing(self, key):
        found = self.found(key, ALL_HEADERS)
        assert "dkim.decrypt.not_oversigned" in found
        oversigned = [b"from", b"from", b"to", b"to", b"subject", b"subject", b"date", b"date"]
        assert "dkim.decrypt.not_oversigned" not in self.found(key, oversigned)

    def test_mime_headers(self, key):
        assert "dkim.decrypt.mime_unsigned" in self.found(key, ALL_HEADERS)
        assert "dkim.decrypt.mime_unsigned" not in self.found(
            key, [*ALL_HEADERS, b"content-type", b"content-transfer-encoding"]
        )

    def test_identity_headers(self, key):
        msg = make(headers={"Reply-To": "support@example.org", "Cc": "bob@example.org"})
        assert "dkim.decrypt.identity_headers_unsigned" in self.found(
            key, ALL_HEADERS, to_bytes(msg)
        )
        assert "dkim.decrypt.identity_headers_unsigned" not in self.found(
            key, [*ALL_HEADERS, b"reply-to", b"cc"], to_bytes(msg)
        )
        assert "dkim.decrypt.identity_headers_unsigned" not in self.found(key, ALL_HEADERS)

    def test_list_unsubscribe(self, key):
        msg = make(
            headers={
                "List-Unsubscribe": f"<https://{DOMAIN}/u/1>",
                "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
            }
        )
        raw = to_bytes(msg)
        assert "dkim.decrypt.unsubscribe_unsigned" in self.found(key, ALL_HEADERS, raw)
        signed = [*ALL_HEADERS, b"list-unsubscribe", b"list-unsubscribe-post"]
        assert "dkim.decrypt.unsubscribe_unsigned" not in self.found(key, signed, raw)
        report = run(sign(raw, key, headers=[*ALL_HEADERS, b"list-unsubscribe"]))
        finding = next(
            f for f in report.overall.findings if f.code == "dkim.decrypt.unsubscribe_unsigned"
        )
        assert "list-unsubscribe-post" in finding.detail
        assert finding.severity.label == "major"

    def test_timestamp(self, key):
        assert "dkim.decrypt.no_timestamp" not in self.found(key, ALL_HEADERS)  # dkimpy: t=
        raw = sign(message(), key).decode()
        stamp = raw.split("t=")[1].split(";")[0]
        stripped = raw.replace(f" t={stamp};", "", 1).encode()
        assert "dkim.decrypt.no_timestamp" in decrypt_codes(stripped)

    def test_identity_outside_the_domain(self, key):
        # dkimpy refuses such an identity: the header is edited (the coverage is offline)
        raw = sign(message(), key).decode()

        def identity(value: str) -> set[str]:
            return decrypt_codes(raw.replace(f"i=@{DOMAIN}", f"i={value}", 1).encode())

        assert "dkim.decrypt.identity_outside_domain" in identity("a@elsewhere.example")
        assert "dkim.decrypt.identity_outside_domain" not in identity(f"a@mail.{DOMAIN}")
        assert "dkim.decrypt.identity_outside_domain" not in identity(f"a@{DOMAIN}")
        # a domain that merely ends with the same letters is not a sub-domain
        assert "dkim.decrypt.identity_outside_domain" in identity(f"a@evil{DOMAIN}")

    def test_headers_without_from(self, key):
        raw = sign(message(), key).decode().replace("h=from : ", "h=", 1)
        found = decrypt_codes(raw.encode())
        assert "dkim.decrypt.not_oversigned" not in found  # auth.dkim reports the missing From


# --------------------------------------------------------------------------- canonicalization


class TestCanonicalization:
    def test_header_fields(self):
        block = b"A: 1\r\nB: two\r\n  folded\r\n\tmore\nC: 3\n"
        assert dd.header_fields(block) == [b"A: 1", b"B: two\r\n  folded\r\n\tmore", b"C: 3"]
        assert dd.header_fields(b"") == []
        assert dd.header_fields(b" leading continuation\r\nA: 1") == [
            b" leading continuation",
            b"A: 1",
        ]
        assert dd.field_name(b"Sub ject : x") == "sub ject"

    def test_relaxed(self):
        field = b"Subject :  Hello \t  big\r\n  world  "
        assert dd.canonical_header(field, "relaxed") == b"subject:Hello big world"
        assert dd.canonical_header(b"X:", "relaxed") == b"x:"

    def test_simple_keeps_everything(self):
        field = b"Subject :  Hello \t  big\r\n  world  "
        assert dd.canonical_header(field, "simple") == field

    def test_the_signature_value_is_emptied(self, key):
        raw = sign(message(), key)
        ctx_signature = dd.dkim_signatures
        from poubelmail.quality.context import MailContext

        ctx = MailContext(raw)
        (signature,) = ctx_signature(ctx)
        data = dd.signed_header_data(ctx, signature, 0)
        assert data is not None
        last = data.split(b"\r\n")[-1]
        assert last.startswith(b"dkim-signature:")
        assert last.endswith(b"b=")
        assert b"bh=" in last
        assert last.count(b"b=") == 1  # the emptied b= (bh= is another tag)

    def test_several_signatures_are_each_decrypted(self, key, other_key):
        first = sign(message(), key)
        both = (
            dkim.sign(
                first,
                b"s2",
                DOMAIN.encode(),
                other_key[0],
                include_headers=ALL_HEADERS,
            )
            + first
        )
        resolver = Dns(
            [
                f"v=DKIM1; p={key[1]}",
                f"v=DKIM1; p={other_key[1]}",
            ]
        )
        # both selectors answer with the same two records: only the first one is the right key
        found = [
            f.code
            for f in run(both, dns=resolver).overall.findings
            if f.code in ("dkim.decrypt.verified", "dkim.decrypt.bad_signature")
        ]
        assert sorted(found) == ["dkim.decrypt.bad_signature", "dkim.decrypt.verified"]


# --------------------------------------------------------------------------- registration


class TestRegistration:
    def test_it_is_an_experimental_check(self):
        registered = default_registry.checks["dkim.decrypt"]
        assert registered.section == "experimental"
        assert registered.category == "authentication"

    def test_sections_decide_whether_it_runs(self, key):
        raw = sign(message(), key)
        resolver = Dns(record(key))

        def run_with(box_sections):
            settings = QualitySettings(sections=box_sections)
            return {
                f.code
                for f in analyze(raw, dns=resolver, settings=settings).overall.findings
                if f.code.startswith("dkim.decrypt")
            }

        assert run_with(("email",)) == set()
        assert run_with(("email", "external")) == set()
        assert "dkim.decrypt.verified" in run_with(("email", "external", "experimental"))

    def test_it_can_be_disabled(self, key):
        settings = QualitySettings(disabled_checks=("dkim.decrypt",))
        report = analyze(sign(message(), key), dns=Dns(record(key)), settings=settings)
        assert not any(f.code.startswith("dkim.decrypt") for f in report.overall.findings)
        assert "dkim.decrypt" in report.checks_disabled
