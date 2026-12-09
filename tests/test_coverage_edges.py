"""Edge cases that complete the coverage of the quality package, the SMTP reply and the CLI."""

from __future__ import annotations

import importlib.util
import sys

import pytest

import poubelmail.quality.checks.mime  # noqa: F401  (registers the checks)
from poubelmail.quality import QualitySettings, Registry, check, ensure_plugins, spelling
from poubelmail.quality.checks import auth_dns, headers
from poubelmail.quality.checks._common import is_non_public_host
from poubelmail.quality.checks.html import _registered
from poubelmail.quality.html_doc import parse_html, url_host
from quality_helpers import DOMAIN, clean_raw, codes, dkim_signed, make, run, to_bytes
from test_quality_engine import GOOD_DNS, FakeResolver

NO_DNS_NOISE = QualitySettings(sections=["email", "external"])


def hop(ip: str) -> bytes:
    received = (
        f"from relay.{DOMAIN} ([{ip}]) by mx.example.net with ESMTPS; "
        "Tue, 08 Dec 2026 13:09:30 +0100"
    )
    return to_bytes(make(headers={"Received": received}))


# ---------------------------------------------------------------------------- entry points


def run_as_main(module: str) -> None:
    """Run a module as ``__main__`` from its file (``runpy.run_module`` breaks on Python 3.10
    when pytest's assertion-rewriting import hook has loaded the module; this way the lines
    also count for the coverage)."""
    spec = importlib.util.find_spec(module)
    assert spec is not None
    assert spec.origin is not None
    with open(spec.origin, encoding="utf-8") as source:
        code = compile(source.read(), spec.origin, "exec")
    exec(code, {"__name__": "__main__", "__file__": spec.origin})


def test_python_dash_m_poubelmail(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["poubelmail", "--help"])
    with pytest.raises(SystemExit) as exit_info:
        run_as_main("poubelmail.__main__")
    assert exit_info.value.code == 0
    assert "--spell-languages" in capsys.readouterr().out


def test_python_dash_m_spelling_module(monkeypatch, capsys):
    pytest.importorskip("spellchecker")
    monkeypatch.setattr(sys, "argv", ["spelling"])
    with pytest.raises(SystemExit) as exit_info:
        run_as_main("poubelmail.quality.spelling")
    assert exit_info.value.code == 2
    assert "usage" in capsys.readouterr().out


# ---------------------------------------------------------------------------- helpers


def test_non_public_hosts_with_odd_addresses():
    assert is_non_public_host("[::1]")
    assert is_non_public_host("999.999.999.999")  # looks like an IP, is not one
    assert not is_non_public_host("8.8.8.8")


def test_reserved_domains():
    assert headers._is_reserved_domain("[10.0.0.1]")
    assert headers._is_reserved_domain("localhost")
    assert not headers._is_reserved_domain("shop-example.io")


def test_registered_domain_of_a_single_label_host():
    assert _registered("localhost") == "localhost"
    assert _registered("a.b.shop.co.uk") == "shop.co.uk"


def test_url_host_of_an_invalid_url():
    assert url_host("http://[bad") == ""
    assert url_host("") == ""


def test_dkim_record_tags():
    assert auth_dns._tags("v=DKIM1; v=2; junk; k=rsa") == {"v": "DKIM1", "k": "rsa"}


def test_registering_a_decorated_function_in_another_registry():
    source, target = Registry(), Registry()

    @check("edge.check", category="x", registry=source)
    def edge(ctx):
        return ()

    target.register_object(edge)
    assert "edge.check" in target.checks
    target.register_object(source.checks["edge.check"])
    assert "edge.check" in target.checks


# ---------------------------------------------------------------------------- headers


def test_reply_to_with_several_valid_addresses_is_fine():
    msg = make(headers={"Reply-To": f"a@{DOMAIN}, b@{DOMAIN}"})
    assert "headers.reply_to.invalid" not in codes(run(to_bytes(msg), settings=NO_DNS_NOISE))


def test_reply_and_sender_without_a_domain_are_ignored_by_the_fake_detector():
    msg = make(headers={"Reply-To": "Foo <>", "Sender": "Foo <>"})
    found = codes(run(to_bytes(msg), settings=QualitySettings(sections=["experimental"])))
    assert not [c for c in found if c.startswith(("fake.reply_to", "fake.forgery.sender"))]


def test_public_and_private_hops():
    private = codes(run(hop("10.1.2.3")))
    public = codes(run(hop("8.8.4.4")))
    assert "transport.private_ip" in private
    assert "transport.private_ip" not in public


def test_invalid_hop_address_with_dns():
    report = run(hop("999.1.1.1"), dns=FakeResolver(txt=GOOD_DNS))
    assert report.dns_enabled
    assert "dns.ptr.missing" not in codes(report)


def test_dkim_key_of_another_type_is_not_measured():
    dns = dict(GOOD_DNS)
    dns[f"s1._domainkey.{DOMAIN}"] = ["v=DKIM1; k=ed25519; p=" + "A" * 44]
    report = run(clean_raw(), dns=FakeResolver(txt=dns))
    assert "dns.dkim.weak_key" not in codes(report)
    assert "dns.dkim.missing" not in codes(report)


# ---------------------------------------------------------------------------- bulk or not


@pytest.mark.parametrize(
    ("header", "value", "reason"),
    [
        ("List-Id", "<news.example.org>", "List-Id"),
        ("List-Unsubscribe", f"<mailto:u@{DOMAIN}>", "List-Unsubscribe"),
        ("Precedence", "bulk", "Precedence"),
    ],
)
def test_bulk_signals(header, value, reason):
    report = run(to_bytes(make(headers={header: value})), settings=NO_DNS_NOISE)
    assert report.mail_type == "bulk"
    assert any(reason in f.detail for f in report.overall.findings if f.code.startswith("unsub"))


# ---------------------------------------------------------------------------- MIME and HTML


def test_forwarded_message_part_is_not_a_text_payload():
    msg = make()
    inner = make(headers={"Subject": "inner"})
    msg.add_attachment(inner)  # message/rfc822: its payload is not bytes
    assert "mime.charset.missing" not in codes(run(to_bytes(msg), settings=NO_DNS_NOISE))


def test_html_parser_problems_and_hidden_text():
    doc = parse_html(
        "<!DOCTYPE html><html><body>"
        "<div style='display:none'>hidden words</div>"
        "<p style='color: #fff; background: #ffffff'>white on white</p>"
        "<p style='color:red;background:blue'>fine</p>"
        "</span><div><b>never closed"
    )
    assert doc.has_doctype
    assert any("without a start tag" in p for p in doc.problems)
    assert any("not closed" in p for p in doc.problems)
    assert doc.hidden_text
    assert "fine" in doc.visible_text


# ---------------------------------------------------------------------------- spelling


def test_the_same_mistake_in_two_paragraphs_is_counted_once():
    pytest.importorskip("spellchecker")
    spelling.configure("en")
    paragraph = (
        "Hello, your order has been shiped today. You can follow the parcel from your "
        "account page. Thanks for your trust."
    )
    report = run(
        to_bytes(make(body=f"{paragraph}\n\n{paragraph}")),
        settings=QualitySettings(sections=["email"], disabled_checks=["headers.*"]),
    )
    finding = next(f for f in report.overall.findings if f.code == "content.spelling.errors")
    assert finding.title.startswith("1 possible")
    spelling.configure(None)


@pytest.mark.parametrize(
    ("word", "expected"),
    [
        ("o'brienxyz", False),
        ("bonjour-merci", True),
        ("xyzzyq-bonjour", False),
        ("jusqu'à", True),
        ("l'xyzzyq", False),
    ],
)
def test_apostrophes_and_hyphens(word, expected):
    pytest.importorskip("spellchecker")
    spelling.configure("fr,en,de")
    assert spelling.is_correct("fr", word) is expected
    spelling.configure(None)


# ---------------------------------------------------------------------------- SMTP and web


def test_a_failing_analysis_never_fails_the_delivery(server, smtp, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("analysis bug")

    monkeypatch.setattr("poubelmail.smtp.analyze", boom)
    smtp.ehlo()
    smtp.mail(f"bounce@{DOMAIN}")
    smtp.rcpt("quality@example.com")
    code, reply = smtp.data(to_bytes(make()))
    assert code == 250
    assert b"quality" not in reply
    assert server.storage.list_messages("quality")


def test_the_dns_resolver_is_created_once(server, monkeypatch):
    created = []

    class Resolver(FakeResolver):
        def __init__(self):
            super().__init__(txt=GOOD_DNS)
            created.append(self)

    monkeypatch.setattr("poubelmail.web.DnsPythonResolver", Resolver)
    http = server.web.app.test_client()
    for _ in range(2):
        r = http.post("/api/quality/analyze?dns=1", data=clean_raw())
        assert r.status_code == 200
        assert r.get_json()["dns"] is True
    assert len(created) == 1


def test_missing_dnspython_is_a_400(server, monkeypatch):
    def broken():
        raise RuntimeError("dnspython is not installed")

    monkeypatch.setattr("poubelmail.web.DnsPythonResolver", broken)
    r = server.web.app.test_client().post("/api/quality/analyze?dns=1", data=clean_raw())
    assert r.status_code == 400
    assert "dnspython" in r.get_json()["error"]


def test_plugins_are_loaded_once():
    assert ensure_plugins() is ensure_plugins()
    assert dkim_signed  # the helper stays importable for the other modules


@pytest.mark.parametrize(
    ("subject_line", "flagged"),
    [
        ("Subject:  padded start", True),
        ("Subject: trailing space ", True),
        ("Subject:\ttabbed", True),
        ("Subject: perfectly fine", False),
    ],
)
def test_subject_padding(subject_line, flagged):
    raw = to_bytes(make(drop=("Subject",)))
    raw = subject_line.encode() + b"\r\n" + raw
    found = "headers.subject.whitespace" in codes(run(raw, settings=NO_DNS_NOISE))
    assert found is flagged


def test_hop_without_an_address():
    received = "from relay.shop-example.io ([]) by mx.example.net with ESMTPS; Tue, 08 Dec 2026 13:09:30 +0100"  # noqa: E501
    raw = to_bytes(make(headers={"Received": received}))
    assert "transport.private_ip" not in codes(run(raw))


def test_html_declarations_and_optional_end_tags():
    doc = parse_html(
        "<!ENTITY x 'y'><div><p>one</div><br></br><div style='display:none'> </div><p>two</p>"
    )
    assert not doc.has_doctype
    assert "one" in doc.visible_text
    assert not doc.hidden_text
