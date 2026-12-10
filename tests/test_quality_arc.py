"""``arc.chain`` and ``arc.forwarding``: the ARC seals of forwarding servers (RFC 8617).

The chains are sealed by dkimpy, an implementation independent from the check.
"""

from __future__ import annotations

import base64
import re

import pytest

from poubelmail.quality import QualitySettings, default_registry
from poubelmail.quality.dns import DnsLookupError
from quality_helpers import codes, run, severity_of

dkim = pytest.importorskip("dkim")
rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

BASE = (
    b"From: alice@example.com\r\nTo: bob@icloud.com\r\nSubject: hello\r\n"
    b"Date: Thu, 10 Dec 2026 10:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n\r\nHello\r\n"
)


class Dns:
    """A resolver with TXT records by name."""

    def __init__(self, records: dict[str, str] | None = None, error: bool = False):
        self.records = records or {}
        self.error = error

    def txt(self, name):
        if self.error:
            raise DnsLookupError("timeout")
        return [self.records[name]] if name in self.records else []

    def mx(self, name):
        return ["mx.test"]

    def addresses(self, name):
        return ["192.0.2.1"]

    def ptr(self, ip):
        return []


class Key:
    def __init__(self):
        key = rsa.generate_private_key(65537, 2048)
        self.pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        spki = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.record = "v=DKIM1; k=rsa; p=" + base64.b64encode(spki).decode()


@pytest.fixture(scope="module")
def keys():
    return [Key(), Key()]


def hop(raw: bytes, domain: bytes, key, *, first: bool = True, algorithm=b"rsa-sha256") -> bytes:
    """Seal ``raw`` as the forwarding server ``domain`` (the validated chain status: pass)."""
    results = b"" if first else b"arc=pass smtp.remote-ip=192.0.2.9; "
    stamped = b"Authentication-Results: mx." + domain + b"; " + results + b"spf=pass\r\n" + raw
    sets = dkim.arc_sign(
        stamped, b"sel", domain, key, b"mx." + domain, signature_algorithm=algorithm
    )
    return b"".join(sets) + stamped


def ed25519_hop(raw: bytes, seed) -> bytes:
    """An Ed25519 seal built by hand (dkimpy cannot sign ARC with Ed25519).

    The data to sign comes from the functions of the check, which the RSA tests above verified
    against dkimpy: this only exercises the Ed25519 branch.
    """
    import hashlib

    from poubelmail.quality.checks import arc as arc_module
    from poubelmail.quality.checks.auth import canonicalize_body
    from poubelmail.quality.context import MailContext

    bh = base64.b64encode(
        hashlib.sha256(canonicalize_body(raw.split(b"\r\n\r\n", 1)[1], "relaxed")).digest()
    )
    aar = b"ARC-Authentication-Results: i=1; mx.ed.test; spf=pass\r\n"

    def sign(message: bytes, kind: str, data_of) -> bytes:
        ctx = MailContext(message)
        headers = arc_module.arc_headers(ctx)
        header = next(h for h in headers if h.kind == kind)
        chain = [arc_module.arc_sets(headers)[1]]
        digest = hashlib.sha256(data_of(ctx, header, chain)).digest()
        signature = base64.b64encode(seed.sign(digest).signature)
        return message.replace(b"b=;", b"b=" + signature + b";", 1)

    ams = (
        b"ARC-Message-Signature: i=1; a=ed25519-sha256; c=relaxed/relaxed; d=ed.test; s=sel;"
        b" h=from:to:subject:date:message-id; bh=" + bh + b"; b=;\r\n"
    )
    message = sign(
        ams + aar + raw,
        "arc-message-signature",
        lambda ctx, h, chain: arc_module.message_data(ctx, h),
    )
    seal = b"ARC-Seal: i=1; a=ed25519-sha256; cv=none; d=ed.test; s=sel; b=;\r\n"
    return sign(seal + message, "arc-seal", lambda ctx, h, chain: arc_module.seal_data(chain, 0))


@pytest.fixture(scope="module")
def one(keys):
    return hop(BASE, b"one.test", keys[0].pem)


@pytest.fixture(scope="module")
def two(keys, one):
    return hop(one, b"two.test", keys[1].pem, first=False)


@pytest.fixture
def dns(keys):
    return Dns(
        {
            "sel._domainkey.one.test": keys[0].record,
            "sel._domainkey.two.test": keys[1].record,
        }
    )


def arc(raw: bytes, resolver=None, **kwargs) -> dict[str, str]:
    report = run(raw, dns=resolver, **kwargs)
    return {c: severity_of(report, c) for c in codes(report) if c.startswith("arc.")}


def edit(raw: bytes, old: str, new: str, count: int = 1) -> bytes:
    text = raw.decode()
    assert old in text
    return text.replace(old, new, count).encode()


def drop(raw: bytes, header: str) -> bytes:
    """``raw`` without the first field starting with ``header`` (folded lines included)."""
    text, n = re.subn(rf"{re.escape(header)}.*?\r\n(?!\s)", "", raw.decode(), count=1, flags=re.S)
    assert n == 1
    return text.encode()


# --------------------------------------------------------------------------- the chain


class TestVerified:
    def test_no_arc_nothing_to_say(self, dns):
        assert arc(BASE, dns) == {}

    def test_one_hop(self, one, dns):
        found = arc(one, dns)
        assert found == {"arc.chain.verified": "info"}

    def test_two_hops(self, two, dns):
        report = run(two, dns=dns)
        finding = next(f for f in report.findings if f.code == "arc.chain.verified")
        assert "2 hop" in finding.title
        assert "one.test -> two.test" in finding.title
        assert arc(two, dns) == {"arc.chain.verified": "info"}

    def test_ed25519(self):
        nacl = pytest.importorskip("nacl.signing")
        seed = nacl.SigningKey.generate()
        raw = ed25519_hop(BASE, seed)
        record = "v=DKIM1; k=ed25519; p=" + base64.b64encode(bytes(seed.verify_key)).decode()
        assert arc(raw, Dns({"sel._domainkey.ed.test": record})) == {"arc.chain.verified": "info"}
        other = nacl.SigningKey.generate()
        record = "k=ed25519; p=" + base64.b64encode(bytes(other.verify_key)).decode()
        found = arc(raw, Dns({"sel._domainkey.ed.test": record}))
        assert found == {"arc.chain.bad_signature": "critical"}
        rsa_record = "v=DKIM1; k=rsa; p=AAAA"
        found = arc(raw, Dns({"sel._domainkey.ed.test": rsa_record}))
        assert found == {"arc.chain.key_invalid": "critical"}

    def test_without_dns_it_is_not_decrypted(self, two):
        found = arc(two)
        assert found == {"arc.chain.not_verified": "info"}
        report = run(two)
        finding = next(f for f in report.findings if f.code == "arc.chain.not_verified")
        assert "2 hop(s): one.test -> two.test" in finding.title

    def test_the_checks_are_in_the_external_section(self):
        assert default_registry.checks["arc.chain"].section == "external"
        assert default_registry.checks["arc.forwarding"].section == "external"
        settings = QualitySettings(sections=["email"])
        assert not settings.check_enabled("arc.chain", "external")


class TestBrokenSignatures:
    def test_header_changed_after_sealing(self, two, dns):
        found = arc(edit(two, "Subject: hello", "Subject: changed"), dns)
        assert found == {"arc.chain.bad_signature": "critical"}
        report = run(edit(two, "Subject: hello", "Subject: changed"), dns=dns)
        finding = next(f for f in report.findings if f.code == "arc.chain.bad_signature")
        assert "ARC-Message-Signature" in finding.title
        assert "two.test" in finding.title

    def test_body_changed_after_sealing(self, two, dns):
        found = arc(edit(two, "Hello", "Hello!"), dns)
        assert found["arc.chain.body_hash_mismatch"] == "critical"

    def test_the_body_hash_is_checked_without_dns(self, two):
        assert arc(edit(two, "Hello", "Hello!"))["arc.chain.body_hash_mismatch"] == "critical"

    def test_authentication_results_changed(self, two, dns):
        found = arc(edit(two, "spf=pass", "spf=fail", count=3), dns)
        assert found["arc.chain.bad_signature"] == "critical"
        report = run(edit(two, "spf=pass", "spf=fail", count=3), dns=dns)
        titles = [f.title for f in report.findings if f.code == "arc.chain.bad_signature"]
        assert any("ARC-Seal" in t for t in titles)

    def test_the_seal_of_an_earlier_hop_is_checked(self, two, dns):
        raw = edit(
            two,
            "ARC-Authentication-Results: i=1; mx.one.test",
            "ARC-Authentication-Results: i=1; mx.evil.test",
        )
        report = run(raw, dns=dns)
        titles = [f.title for f in report.findings if f.code == "arc.chain.bad_signature"]
        assert any("hop 1" in t and "ARC-Seal" in t for t in titles)


class TestKeys:
    def test_key_missing(self, one):
        assert arc(one, Dns())["arc.chain.key_missing"] == "major"

    def test_lookup_failed(self, one):
        assert arc(one, Dns(error=True))["arc.chain.key_lookup_failed"] == "minor"

    @pytest.mark.parametrize(
        "record",
        ["v=DKIM1; k=rsa; p=", "v=DKIM1; k=rsa; p=@@@", "v=DKIM1; k=ed25519; p=AAAA"],
    )
    def test_unusable_keys(self, one, record):
        found = arc(one, Dns({"sel._domainkey.one.test": record}))
        assert found["arc.chain.key_invalid"] == "critical"

    def test_not_an_rsa_key(self, one):
        record = "v=DKIM1; k=rsa; p=" + base64.b64encode(b"\x30\x03\x02\x01\x01").decode()
        assert arc(one, Dns({"sel._domainkey.one.test": record}))["arc.chain.key_invalid"]

    def test_another_rsa_key(self, one, keys):
        found = arc(one, Dns({"sel._domainkey.one.test": keys[1].record}))
        assert found["arc.chain.bad_signature"] == "critical"


# --------------------------------------------------------------------------- the structure


class TestStructure:
    def test_missing_header_of_a_set(self, two, dns):
        found = arc(drop(two, "ARC-Message-Signature: i=1"), dns)
        assert found["arc.chain.incomplete"] == "critical"
        assert "arc.chain.verified" not in found

    def test_duplicated_header(self, one, dns):
        seal = re.search(r"ARC-Seal: i=1.*?\r\n(?!\s)", one.decode(), re.S)
        assert seal
        raw = seal.group(0).encode() + one
        assert arc(raw, dns)["arc.chain.duplicate"] == "critical"

    def test_gap_in_the_instances(self, two, dns):
        raw = two.decode()
        for name in ("ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results"):
            raw = raw.replace(f"{name}: i=2", f"{name}: i=3")
        assert arc(raw.encode(), dns)["arc.chain.gap"] == "critical"

    @pytest.mark.parametrize("instance", ["0", "51", "x"])
    def test_invalid_instance(self, one, dns, instance):
        raw = edit(one, "ARC-Seal: i=1", f"ARC-Seal: i={instance}")
        assert arc(raw, dns)["arc.chain.invalid_instance"] == "critical"

    def test_first_seal_must_be_none(self, one, dns):
        raw = edit(one, "cv=none", "cv=pass")
        assert arc(raw, dns)["arc.chain.bad_first_cv"] == "critical"

    def test_later_seals_are_pass_or_fail(self, two, dns):
        raw = edit(two, "ARC-Seal: i=2; cv=pass", "ARC-Seal: i=2; cv=none")
        assert arc(raw, dns)["arc.chain.bad_cv"] == "critical"

    def test_a_failed_chain(self, two, dns):
        raw = edit(two, "ARC-Seal: i=2; cv=pass", "ARC-Seal: i=2; cv=fail")
        found = arc(raw, dns)
        assert found["arc.chain.failed"] == "critical"
        report = run(raw, dns=dns)
        finding = next(f for f in report.findings if f.code == "arc.chain.failed")
        assert "hop 2" in finding.title
        assert "two.test" in finding.title

    def test_missing_tags(self, one, dns):
        raw = edit(one, "; s=sel;", ";", count=1)
        assert arc(raw, dns)["arc.chain.missing_tag"] == "critical"

    def test_authentication_results_without_server_id(self, one, dns):
        raw = edit(
            one, "ARC-Authentication-Results: i=1; mx.one.test", "ARC-Authentication-Results: i=1; "
        )
        assert arc(raw, dns)["arc.chain.missing_tag"] == "major"

    def test_algorithm_not_allowed(self, one, dns):
        raw = edit(
            one,
            "ARC-Message-Signature: i=1; a=rsa-sha256",
            "ARC-Message-Signature: i=1; a=rsa-sha1",
        )
        assert arc(raw, dns)["arc.chain.weak_algorithm"] == "major"

    def test_unknown_algorithm_cannot_be_decrypted(self, one, dns):
        raw = edit(one, "ARC-Seal: i=1; cv=none; a=rsa-sha256", "ARC-Seal: i=1; cv=none; a=md5")
        found = arc(raw, dns)
        assert found["arc.chain.weak_algorithm"] == "major"
        assert found["arc.chain.bad_signature"] == "critical"

    def test_seal_with_headers(self, one, dns):
        raw = edit(one, "ARC-Seal: i=1;", "ARC-Seal: i=1; h=from;")
        assert arc(raw, dns)["arc.chain.seal_headers"] == "major"

    def test_message_signature_covering_arc_headers(self, one, dns):
        raw = re.sub(
            r"(ARC-Message-Signature:.*?h=)", r"\1arc-seal : ", one.decode(), count=1, flags=re.S
        )
        assert arc(raw.encode(), dns)["arc.chain.ams_signs_arc"] == "major"

    def test_message_signature_without_from(self, one, dns):
        raw = re.sub(
            r"(ARC-Message-Signature:.*?\sh=)[^;]*;",
            r"\1to : subject;",
            one.decode(),
            count=1,
            flags=re.S,
        )
        assert arc(raw.encode(), dns)["arc.chain.from_not_signed"] == "major"


# --------------------------------------------------------------------------- forwarding


class TestForwarding:
    @pytest.mark.parametrize(
        "header", ["Resent-From: carol@example.org", "X-Forwarded-To: bob@icloud.com"]
    )
    def test_forwarded_without_arc(self, header):
        raw = header.encode() + b"\r\n" + BASE
        assert arc(raw)["arc.forwarded.no_arc"] == "minor"

    def test_forwarded_with_arc_is_fine(self, one):
        raw = b"X-Forwarded-To: bob@icloud.com\r\n" + one
        assert "arc.forwarded.no_arc" not in arc(raw)

    def test_a_plain_message(self):
        assert arc(BASE) == {}

    def test_icloud_requires_arc_on_forwarded_mail(self):
        raw = b"Resent-From: carol@example.org\r\n" + BASE
        report = run(raw, providers=["icloud", "gmail"])
        assert severity_of(report, "arc.forwarded.no_arc", "icloud") == "major"
        assert severity_of(report, "arc.forwarded.no_arc", "gmail") == "minor"
        bulk = run(raw, providers=["icloud"], mail_type="bulk")
        assert severity_of(bulk, "arc.forwarded.no_arc", "icloud") == "critical"
        card = bulk.providers["icloud"].to_dict()
        finding = next(f for f in card["findings"] if f["code"] == "arc.forwarded.no_arc")
        assert "ARC" in finding["recommendation"]
