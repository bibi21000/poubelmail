"""The ``quality`` mailbox end to end: SMTP, REST API, Python client, CLI options."""

from __future__ import annotations

import pytest

from poubelmail_client import PoubelmailClient, PoubelmailError, QualityReport
from quality_helpers import DOMAIN, HTML, make, to_bytes


@pytest.fixture
def http(server):
    return server.web.app.test_client()


def send(smtp, msg, rcpt="quality@example.com"):
    """Send a message and return the SMTP reply of the DATA command."""
    smtp.ehlo()
    smtp.mail(f"bounce@{DOMAIN}")
    smtp.rcpt(rcpt)
    code, reply = smtp.data(msg.as_bytes() if hasattr(msg, "as_bytes") else msg)
    assert code == 250, reply
    return reply.decode()


def test_the_smtp_reply_carries_the_score(smtp):
    reply = send(smtp, make())
    assert "queued as 1; quality " in reply
    assert "/100 (" in reply
    assert "major" in reply


def test_other_boxes_get_the_ordinary_reply(smtp):
    assert send(smtp, make(), rcpt="alice@example.com").endswith("queued as 1")


def test_the_quality_box_name_is_matched_by_prefix_but_not_loosely(smtp):
    assert "quality " in send(smtp, make(), rcpt="quality-gmail@example.com")
    assert "quality " not in send(smtp, make(), rcpt="qualityteam@example.com")


def test_report_of_a_message_in_the_quality_box(smtp, http):
    send(smtp, make(html=HTML), rcpt="quality-strict@example.com")
    data = http.get("/api/quality-strict/id/1").get_json()
    report = data["quality"]
    assert report["score"] <= 79
    assert report["grade"] in ("C", "D", "F")
    assert report["mail_type"] == "transactional"
    assert report["dns"] is False
    assert {f["code"] for f in report["findings"]} >= {"auth.dkim.missing"}
    assert set(report["providers"]) == {"gmail", "icloud", "outlook", "yahoo"}
    assert report["checks_run"] > 20
    assert report["checks_failed"] == {}
    # the usual fields of the message are still there
    assert data["subject"] == "Your order 1234 has shipped"
    assert data["text"]
    # the Received header written by poubelmail is part of the analysis
    assert "transport.no_tls" in {f["code"] for f in report["findings"]}


def test_the_listing_of_the_quality_box_has_score_summaries(smtp, http):
    send(smtp, make())
    send(smtp, make(headers={"Subject": "SECOND ORDER SHIPPED NOW!!!"}))
    listing = http.get("/api/quality").get_json()
    assert [m["quality"]["grade"] in "ABCDF" for m in listing["messages"]] == [True, True]
    first = listing["messages"][0]["quality"]
    assert {"score", "grade", "counts", "providers", "lowest_score"} <= set(first)


def test_ordinary_boxes_have_no_summary_unless_asked(smtp, http):
    send(smtp, make(), rcpt="alice@example.com")
    asked = http.get("/api/alice?quality=1").get_json()["messages"][0]
    assert asked["quality"]["score"] >= 0
    assert "quality" not in http.get("/api/boxes/alice/id/1").get_json()


@pytest.mark.parametrize("url", ["/api/boxes/alice/id/1/quality", "/api/alice/id/1/quality"])
def test_any_message_can_be_analysed(smtp, http, url):
    send(smtp, make(), rcpt="alice@example.com")
    report = http.get(url).get_json()
    assert report["score"] >= 0
    assert report["providers"]


def test_query_options(smtp, http):
    send(smtp, make())
    base = "/api/boxes/quality/id/1/quality"
    only = http.get(base + "?provider=gmail,icloud").get_json()
    assert set(only["providers"]) == {"gmail", "icloud"}
    repeated = http.get(base + "?provider=gmail&provider=yahoo").get_json()
    assert set(repeated["providers"]) == {"gmail", "yahoo"}
    bulk = http.get(base + "?type=bulk").get_json()
    assert bulk["mail_type"] == "bulk"
    assert bulk["mail_type_requested"] == "bulk"
    major = http.get(base + "?min_severity=major").get_json()
    assert {f["severity"] for f in major["findings"]} <= {"major", "critical"}
    assert major["score"] == http.get(base).get_json()["score"]  # hiding is display only


@pytest.mark.parametrize(
    ("query", "message"),
    [
        ("provider=nope", "unknown provider"),
        ("type=weird", "type must be one of"),
        ("min_severity=nasty", "invalid severity"),
    ],
)
def test_bad_options_are_400(smtp, http, query, message):
    send(smtp, make())
    response = http.get(f"/api/boxes/quality/id/1/quality?{query}")
    assert response.status_code == 400
    assert message in response.get_json()["error"]
    assert http.get(f"/api/quality/id/1?{query}").status_code == 400
    assert http.get(f"/api/quality?{query}").status_code == 400


def test_missing_and_rejected_messages(smtp, http):
    assert http.get("/api/boxes/quality/id/99/quality").status_code == 404
    smtp.ehlo()
    smtp.mail("bounce@shop-example.io")
    code, _ = smtp.rcpt("notexist@example.com")
    assert code == 550
    smtp.rset()
    records = http.get("/api/bounce").get_json()["messages"]
    assert records
    assert records[0]["kind"] == "rejected"
    response = http.get(f"/api/boxes/bounce/id/{records[0]['id']}/quality")
    assert response.status_code == 400
    assert "no content" in response.get_json()["error"]
    # rejected records are skipped, not analysed, in a listing that asks for scores
    assert "quality" not in http.get("/api/bounce?quality=1").get_json()["messages"][0]


def test_dns_option_needs_dnspython_or_a_resolver(smtp, http, monkeypatch):
    send(smtp, make())
    import poubelmail.web as web

    def missing():
        raise RuntimeError("DNS checks need dnspython: pip install 'poubelmail[quality-dns]'")

    monkeypatch.setattr(web, "DnsPythonResolver", missing)
    response = http.get("/api/boxes/quality/id/1/quality?dns=1")
    assert response.status_code == 400
    assert "quality-dns" in response.get_json()["error"]
    assert http.get("/api/boxes/quality/id/1/quality?dns=0").get_json()["dns"] is False


def test_dns_option_uses_the_resolver(smtp, http, monkeypatch):
    from test_quality_engine import GOOD_DNS, FakeResolver

    send(smtp, make())
    import poubelmail.web as web

    monkeypatch.setattr(web, "DnsPythonResolver", lambda: FakeResolver(txt=GOOD_DNS))
    report = http.get("/api/boxes/quality/id/1/quality?dns=1").get_json()
    assert report["dns"] is True
    codes = {f["code"] for f in report["findings"]}
    assert "dns.skipped" not in codes
    assert "dns.dkim.key_missing" not in codes


def test_dns_by_default_from_the_config(make_server, monkeypatch):
    import poubelmail.web as web
    from test_quality_engine import GOOD_DNS, FakeResolver

    monkeypatch.setattr(web, "DnsPythonResolver", lambda *a, **k: FakeResolver(txt=GOOD_DNS))
    monkeypatch.setattr("poubelmail.cli.DnsPythonResolver", lambda *a, **k: None)
    server = make_server(quality_dns=True)
    import smtplib

    with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10) as connection:
        send(connection, make())
    report = server.web.app.test_client().get("/api/boxes/quality/id/1/quality").get_json()
    assert report["dns"] is True


def test_analyze_endpoint_without_smtp(http):
    raw = to_bytes(make(html=HTML))
    response = http.post(
        f"/api/quality/analyze?mail_from=b@{DOMAIN}&rcpt=a@gmail.com&provider=gmail",
        data=raw.replace(b"\r\n", b"\n"),  # bare LF is normalised
        content_type="message/rfc822",
    )
    report = response.get_json()
    assert response.status_code == 200
    assert list(report["providers"]) == ["gmail"]
    assert report["recipient_providers"] == ["gmail"]
    assert "headers.bare_newline" not in {f["code"] for f in report["findings"]}
    assert "auth.alignment.spf_only" in {f["code"] for f in report["findings"]}
    assert http.post("/api/quality/analyze", data=b"  ").status_code == 400
    assert http.post("/api/quality/analyze?type=x", data=raw).status_code == 400


def test_plugins_endpoint(http):
    data = http.get("/api/quality/plugins").get_json()
    assert {p["name"] for p in data["providers"]} >= {"gmail", "icloud", "outlook", "yahoo"}
    assert all(p["guidelines"] and p["docs_url"] for p in data["providers"])
    ids = {c["id"] for c in data["checks"]}
    assert {"headers.required", "auth.dkim", "content.links", "unsubscribe.bulk", "dns.spf"} <= ids
    assert all(c["description"] and c["builtin"] for c in data["checks"])


def test_a_box_called_quality_still_serves_its_messages_by_subject(smtp, http):
    send(smtp, make(headers={"Subject": "hello"}))
    assert http.get("/api/quality/hello").get_json()["subject"] == "hello"
    assert http.get("/api/boxes/quality/hello").get_json()["quality"]["score"] >= 0


# ---------------------------------------------------------------------------- client


def test_client_reports(smtp, client: PoubelmailClient):
    send(smtp, make(html=HTML), rcpt="quality-strict@example.com")
    (message,) = client.wait_for_messages("quality-strict", timeout=5)
    assert isinstance(message.quality, QualityReport)
    assert message.quality.score == client.quality_report("quality-strict", message.id).score
    assert message.quality.providers["gmail"].name == "gmail"
    assert message.quality.has("auth.dkim.missing")
    finding = next(f for f in message.quality.findings if f.code == "auth.dkim.missing")
    assert finding.severity == "major"
    assert finding.recommendation
    assert "auth.dkim.missing" in str(finding)
    assert message.quality.providers["gmail"].guidelines
    listed = client.list_messages("quality-strict")
    assert listed[0].quality["grade"] in "ABCDF"

    narrowed = client.quality_report(
        "quality-strict", message.id, provider="icloud", mail_type="bulk", min_severity="major"
    )
    assert list(narrowed.providers) == ["icloud"]
    assert narrowed.mail_type == "bulk"
    assert {f.severity for f in narrowed.findings} <= {"major", "critical"}
    assert client.quality_report(
        "quality-strict", message.id, provider=["gmail", "yahoo"]
    ).providers.keys() == {"gmail", "yahoo"}
    with pytest.raises(PoubelmailError, match="unknown provider"):
        client.quality_report("quality-strict", message.id, provider="nope")


def test_client_analyze_without_sending(client: PoubelmailClient):
    msg = make(html=HTML)
    for payload in (msg, msg.as_bytes(), msg.as_string()):
        report = client.analyze_quality(payload, mail_from=f"b@{DOMAIN}", rcpt_tos=["a@gmail.com"])
        assert report.recipient_providers
        assert report.has("auth.dkim.missing")
    assert client.quality_plugins()["providers"]


def test_assert_score(smtp, client):
    send(smtp, make(), rcpt="quality-strict@example.com")
    report = client.quality_report("quality-strict", 1)
    report.assert_score(0)
    with pytest.raises(AssertionError, match=r"below 100\n.*auth.dkim.missing"):
        report.assert_score(100)
    with pytest.raises(AssertionError, match=r"gmail|below"):
        report.assert_score(100, provider="gmail")
    assert report.at_least("major")


# ---------------------------------------------------------------------------- CLI


def test_cli_options_and_help():
    from click.testing import CliRunner

    from poubelmail.cli import cli

    result = CliRunner().invoke(cli, ["--help"])
    assert "--quality-plugin" in result.output
    assert "--quality-dns" in result.output
    assert "quality mailbox" in result.output


def test_cli_loads_quality_plugins_and_fails_early(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from poubelmail.cli import cli

    result = CliRunner().invoke(
        cli, ["--db", str(tmp_path / "x.db"), "--quality-plugin", "no_such_module_for_quality"]
    )
    assert result.exit_code != 0
    assert "cannot start the server" in result.output


def test_server_registers_plugin_modules(make_server, tmp_path, monkeypatch):
    from poubelmail.quality import default_registry

    (tmp_path / "quality_plugin_for_test.py").write_text(
        "from poubelmail.quality import Provider, register_provider\n"
        "@register_provider\nclass Mine(Provider):\n"
        "    name = 'from-config'\n    domains = ('mine.org',)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    server = make_server(quality_plugins=("quality_plugin_for_test",))
    try:
        data = server.web.app.test_client().get("/api/quality/plugins").get_json()
        assert "from-config" in {p["name"] for p in data["providers"]}
    finally:
        default_registry.remove_provider("from-config")
