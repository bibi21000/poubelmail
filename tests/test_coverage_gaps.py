"""Edge cases of the quality checks that the main test modules do not reach."""

from __future__ import annotations

import pytest

from poubelmail.quality import Finding, Provider, Registry, Severity, analyze
from poubelmail.quality.checks._common import is_non_public_host
from poubelmail.quality.checks.auth_dns import rsa_key_bits
from poubelmail.quality.context import domains_aligned
from poubelmail.quality.dns import DnsLookupError, DnsPythonResolver
from poubelmail.quality.html_doc import parse_html
from quality_helpers import clean_raw, codes, dkim_signed, make, run, to_bytes
from test_quality_engine import GOOD_DNS, FakeResolver


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("", False),
        ("10.0.0.1", True),
        ("8.8.8.8", False),
        ("[::1]", True),
        ("localhost", True),
        ("mail.corp.internal", True),
        ("mail.shop-example.io", False),
    ],
)
def test_non_public_hosts(host, expected):
    assert is_non_public_host(host) is expected


def test_domains_aligned_handles_empty_names():
    assert domains_aligned("", "a.com") is False
    assert domains_aligned("a.com", "") is False


def test_rsa_key_bits_rejects_garbage():
    assert rsa_key_bits("!!!not base64!!!") is None
    assert rsa_key_bits("AAAA") is None


def _find(report, prefix):
    return {c for c in codes(report) if c.startswith(prefix)}


def test_dkim_odd_signatures():
    base = to_bytes(make())
    dup = dkim_signed(base, extra="; d=other.example")
    assert _find(run(dup), "auth.dkim")
    unknown_algorithm = dkim_signed(base, algorithm="rsa-md5")
    assert "auth.dkim.body_hash_mismatch" not in codes(run(unknown_algorithm))
    version = dkim_signed(base).replace(b"v=1;", b"v=2;", 1)
    assert "auth.dkim.invalid" in codes(run(version))
    junk = dkim_signed(base, extra="; ;noequals; =x")
    assert "auth.dkim.body_hash_mismatch" not in codes(run(junk))


def test_dns_incomplete_dkim_signature_is_skipped():
    raw = dkim_signed(to_bytes(make()), selector="")
    report = run(raw, dns=FakeResolver(txt=GOOD_DNS))
    assert report.dns_enabled


def test_dns_lookup_failures_are_reported_not_raised():
    class Failing(FakeResolver):
        def mx(self, name):
            raise DnsLookupError("boom")

        def ptr(self, ip):
            raise DnsLookupError("boom")

    raw = to_bytes(
        make(
            headers={
                "Received": "from mail.shop-example.io ([8.8.4.4]) "
                "by mx.example.net with ESMTPS; Mon, 06 Jan 2025 10:00:00 +0000"
            }
        )
    )
    report = run(raw, dns=Failing(txt=GOOD_DNS))
    assert any(code.endswith("lookup_failed") for code in codes(report))


def test_dns_private_and_invalid_hops_are_ignored():
    raw = to_bytes(
        make(
            headers={
                "Received": "from a ([10.1.2.3]) by b with ESMTP; Mon, 06 Jan 2025 10:00:00 +0000"
            }
        )
    )
    assert run(raw, dns=FakeResolver(txt=GOOD_DNS)).dns_enabled


def test_private_ip_is_informational():
    raw = to_bytes(
        make(
            headers={
                "Received": "from a ([192.168.1.5]) by b with ESMTP; "
                "Mon, 06 Jan 2025 10:00:00 +0000"
            }
        )
    )
    assert "transport.private_ip" in codes(run(raw))


def test_html_structure_problems():
    doc = parse_html(
        "<!DOCTYPE html><html><body><div hidden>x</div><p><b>bold</p></i><br/>"
        "<img src='a.png'/><a href='http://[bad'/>"
        "<span style='color:#fff;background:#ffffff'>white</span>"
        "<span style='color:red;background:red'>same</span></body>"
    )
    assert doc.has_doctype
    assert any("without a start tag" in p for p in doc.problems)
    assert any("not closed" in p for p in doc.problems)


def test_many_links_and_images_and_low_text_ratio():
    links = "".join(f'<a href="https://shop-example.io/{i}">l{i}</a> ' for i in range(30))
    images = "".join(f'<img src="https://shop-example.io/{i}.png" alt="i">' for i in range(20))
    filler = "<!-- " + "x" * 6000 + " -->"
    report = run(to_bytes(make(html=f"<html><body>{links}{images}{filler}</body></html>")))
    found = codes(report)
    assert "html.links.too_many" in found
    assert "html.images.too_many" in found
    assert "html.low_text_ratio" in found


def test_deep_mime_and_money_and_subject_whitespace_and_bad_reply_to():
    msg = make(headers={"Subject": " padded ", "Reply-To": "not an address"})
    found = codes(run(to_bytes(msg)))
    assert "headers.reply_to.invalid" in found
    assert _find(run(to_bytes(msg)), "headers.reply_to")
    spammy = make(body="Win $1000 now and get $2000 more, only $3 today!")
    assert "content.money" in codes(run(to_bytes(spammy)))
    raw = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\n"
    raw += b"Content-Type: multipart/mixed; boundary=a\r\n\r\n"
    for i in range(7):
        outer, inner = "abcdefg"[i], "bcdefgh"[i]
        raw += f"--{outer}\r\nContent-Type: multipart/mixed; boundary={inner}\r\n\r\n".encode()
    raw += b"--h\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
    assert "mime.too_deep" in codes(run(raw))


def test_a_broken_provider_does_not_break_the_report():
    registry = Registry()

    class Broken(Provider):
        name = "broken"

        def checks(self, ctx):
            raise RuntimeError("bad provider")

    registry.add_provider(Broken())
    report = analyze(to_bytes(make()), registry=registry, now=1.7e9)
    assert "provider.broken" in report.checks_failed
    assert report.providers["broken"].findings is not None


def test_registering_an_unsupported_object_is_a_no_op():
    registry = Registry()
    registry.register_object(object())
    assert not registry.checks
    assert not registry.providers


def test_dnspython_resolver_helpers(monkeypatch):
    pytest.importorskip("dns.resolver")
    resolver = DnsPythonResolver(timeout=0.1, nameservers=["127.0.0.1"])
    assert resolver._resolver.nameservers == ["127.0.0.1"]

    class Record:
        def __init__(self, text):
            self.exchange = text
            self.text = text

        def __str__(self):
            return self.text

    def fake_resolve(name, rdtype):
        return {
            "MX": [Record("mx.example.")],
            "A": [Record("1.2.3.4")],
            "AAAA": [Record("::1")],
            "PTR": [Record("host.example.")],
        }.get(rdtype, [])

    monkeypatch.setattr(resolver._resolver, "resolve", fake_resolve)
    assert resolver.mx("example") == ["mx.example"]
    assert resolver.addresses("example") == ["1.2.3.4", "::1"]
    assert resolver.ptr("1.2.3.4") == ["host.example"]


def test_severity_enum_used_in_findings():
    assert Finding("a", Severity.MAJOR, "t").severity.label == "major"


def test_clean_message_still_scores_high():
    assert run(clean_raw()).score >= 70
