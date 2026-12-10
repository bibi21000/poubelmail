"""Scoring, provider profiles, plugins and DNS checks."""

from __future__ import annotations

import pytest

from poubelmail.quality import (
    Finding,
    MailContext,
    Provider,
    QualitySettings,
    Registry,
    Severity,
    analyze,
    check,
    compute_score,
    default_registry,
    grade_for,
    register_provider,
)
from poubelmail.quality.checks.auth_dns import rsa_key_bits
from poubelmail.quality.dns import DnsLookupError, DnsPythonResolver
from poubelmail.quality.engine import UnknownProviderError
from poubelmail.quality.special import is_quality_box
from quality_helpers import (
    DOMAIN,
    NOW,
    clean_raw,
    codes,
    dkim_signed,
    make,
    run,
    severity_of,
    to_bytes,
)


def finding(severity: Severity, code: str = "x") -> Finding:
    return Finding(code, severity, "t")


# ---------------------------------------------------------------------------- scoring


@pytest.mark.parametrize(
    ("severities", "score"),
    [
        ([], 100),
        ([Severity.INFO] * 5, 100),
        ([Severity.MINOR], 96),
        ([Severity.MINOR] * 3, 88),
        ([Severity.MAJOR], 79),  # 88 capped at 79
        ([Severity.MAJOR] * 2, 76),
        ([Severity.MAJOR] * 3, 64),
        ([Severity.CRITICAL], 40),  # 70 capped at 40
        ([Severity.CRITICAL] * 3, 10),
        ([Severity.CRITICAL] * 4, 0),
    ],
)
def test_score(severities, score):
    assert compute_score([finding(s) for s in severities]) == score


def test_the_worst_severity_caps_the_score():
    assert compute_score([finding(Severity.CRITICAL)] + [finding(Severity.INFO)] * 9) <= 40
    assert compute_score([finding(Severity.MAJOR)]) < 80


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (100, "A"),
        (95, "A"),
        (94, "B"),
        (85, "B"),
        (84, "C"),
        (70, "C"),
        (69, "D"),
        (50, "D"),
        (49, "F"),
        (0, "F"),
    ],
)
def test_grades(score, grade):
    assert grade_for(score)[0] == grade


def test_severity_parse():
    assert Severity.parse("Major") is Severity.MAJOR
    assert Severity.parse(Severity.INFO) is Severity.INFO
    with pytest.raises(ValueError, match="invalid severity"):
        Severity.parse("nasty")


def test_report_serialisation():
    report = run(to_bytes(make()))
    data = report.to_dict()
    assert data["score"] == report.score
    assert data["grade"] == report.grade
    assert set(data["providers"]) == {"gmail", "icloud", "outlook", "yahoo"}
    assert data["findings"][0]["severity"] == "major"  # most severe first
    assert {"code", "severity", "category", "title", "detail", "recommendation"} <= set(
        data["findings"][0]
    )
    assert data["recommendations"]
    assert data["providers"]["gmail"]["guidelines"]
    assert all(
        f["severity"] != "info" for f in report.to_dict(min_severity=Severity.MINOR)["findings"]
    )
    summary = report.summary()
    assert summary["lowest_score"] == report.lowest_score <= report.score


# ---------------------------------------------------------------------------- providers


def test_providers_weigh_findings_differently():
    bulk = run(to_bytes(make()), mail_type="bulk")
    assert severity_of(bulk, "auth.dkim.missing") == "major"
    for name in ("gmail", "icloud", "outlook", "yahoo"):
        assert severity_of(bulk, "auth.dkim.missing", name) == "critical"
        assert bulk.providers[name].score < bulk.score
    # Apple does not ask for the List-Unsubscribe headers, Gmail and Yahoo do.
    assert severity_of(bulk, "unsubscribe.missing_header", "icloud") == "minor"
    assert severity_of(bulk, "unsubscribe.missing_header", "gmail") == "critical"
    with_header = run(
        to_bytes(make(headers={"List-Unsubscribe": f"<https://{DOMAIN}/u/1>"})), mail_type="bulk"
    )
    assert severity_of(with_header, "unsubscribe.missing_one_click", "yahoo") == "major"
    assert severity_of(with_header, "unsubscribe.missing_one_click", "gmail") == "critical"


def test_transactional_mail_does_not_get_bulk_overrides():
    report = run(to_bytes(make()))
    assert severity_of(report, "auth.dkim.missing", "gmail") == "major"


def test_provider_specific_recommendation_and_origin():
    raw = to_bytes(make(headers={"List-Unsubscribe": f"<https://{DOMAIN}/u/1>"}))
    report = run(raw, mail_type="bulk")
    gmail = next(
        f for f in report.providers["gmail"].findings if f.code == "unsubscribe.missing_one_click"
    )
    assert "Gmail requires one-click" in gmail.recommendation
    assert gmail.provider == "gmail"
    generic = next(f for f in report.findings if f.code == "unsubscribe.missing_one_click")
    assert "Gmail" not in generic.recommendation
    assert generic.provider is None
    # a finding the provider does not touch keeps no provider mark
    unchanged = next(f for f in report.providers["gmail"].findings if f.code == "dns.skipped")
    assert unchanged.provider is None


def test_gmail_clips_large_html_and_wants_feedback_id_for_bulk():
    big = dkim_signed(
        to_bytes(
            make(
                html="<!DOCTYPE html><html><head><title>t</title></head><body><p>"
                + "word " * 22000
                + "</p></body></html>"
            )
        )
    )
    report = run(big)
    assert severity_of(report, "size.html_large") == "minor"
    assert severity_of(report, "size.html_large", "gmail") == "major"
    assert severity_of(report, "size.html_large", "yahoo") == "minor"
    bulk = run(to_bytes(make()), mail_type="bulk")
    assert severity_of(bulk, "gmail.feedback_id", "gmail") == "minor"
    assert "gmail.feedback_id" not in codes(bulk, "yahoo")
    assert "gmail.feedback_id" not in codes(run(to_bytes(make())), "gmail")


def test_freemail_from_is_critical_for_gmail_only_when_it_is_gmail():
    raw = dkim_signed(to_bytes(make(headers={"From": "Shop <me@gmail.com>"})), domain="gmail.com")
    report = run(raw, mail_from="me@gmail.com")
    assert severity_of(report, "headers.from.freemail_domain") == "major"
    assert severity_of(report, "headers.from.freemail_domain", "gmail") == "critical"
    other = run(
        dkim_signed(to_bytes(make(headers={"From": "Shop <me@yahoo.com>"})), domain="yahoo.com"),
        mail_from="me@yahoo.com",
    )
    assert severity_of(other, "headers.from.freemail_domain", "gmail") == "major"


def test_icloud_size_limit_is_20_mb():
    raw = dkim_signed(
        to_bytes(make(attachments=[("a.pdf", b"%PDF" + b"x" * 16_000_000, "application/pdf")]))
    )
    report = run(raw)  # 20 MB after base64
    assert severity_of(report, "icloud.size_limit", "icloud") == "critical"
    assert "icloud.size_limit" not in codes(report, "gmail")


def test_outlook_needs_dkim_alignment_for_bulk():
    raw = dkim_signed(to_bytes(make()), domain="esp.net")
    report = run(raw, mail_type="bulk")
    assert severity_of(report, "auth.alignment.spf_only") == "minor"
    assert severity_of(report, "auth.alignment.spf_only", "outlook") == "major"


def test_provider_selection_and_recipient_providers():
    report = run(clean_raw(), providers=["gmail"], rcpt_tos=["a@gmail.com", "b@sub.icloud.com"])
    assert list(report.providers) == ["gmail"]
    assert report.recipient_providers == ["gmail"]
    everyone = run(
        clean_raw(), rcpt_tos=["a@gmail.com", "b@icloud.com", "c@hotmail.fr", "d@yahoo.fr"]
    )
    assert everyone.recipient_providers == ["gmail", "icloud", "outlook", "yahoo"]
    assert run(clean_raw(), providers=[]).providers == {}
    with pytest.raises(UnknownProviderError, match=r"nope.*available: gmail"):
        run(clean_raw(), providers=["nope"])


def test_recipient_domains_come_from_the_envelope_and_the_headers():
    msg = make(headers={"To": "a@gmail.com", "Cc": "b@icloud.com"})
    report = analyze(dkim_signed(to_bytes(msg)), mail_from=f"b@{DOMAIN}", now=NOW)
    assert report.recipient_providers == ["gmail", "icloud"]


# ---------------------------------------------------------------------------- plugins


@pytest.fixture
def registry():
    from poubelmail.quality import ensure_plugins

    ensure_plugins()
    fresh = Registry()
    fresh.checks.update(default_registry.checks)
    fresh.providers.update(default_registry.providers)
    return fresh


def test_a_check_plugin_adds_findings(registry):
    @check("custom.footer", category="content", description="Needs a footer", registry=registry)
    def footer(ctx):
        if "unsubscribe" not in ctx.text.lower():
            yield Finding(
                "custom.footer.missing", Severity.MINOR, "No footer", recommendation="Add one"
            )

    report = analyze(clean_raw(), mail_from=f"b@{DOMAIN}", now=NOW, registry=registry)
    found = next(f for f in report.findings if f.code == "custom.footer.missing")
    assert found.category == "content"  # filled in from the check
    assert registry.checks["custom.footer"].description == "Needs a footer"
    assert "custom.footer" not in default_registry.checks


def test_a_broken_check_does_not_break_the_report(registry):
    @check("custom.crash", category="content", registry=registry)
    def crash(ctx):
        raise RuntimeError("boom")

    report = analyze(clean_raw(), mail_from=f"b@{DOMAIN}", now=NOW, registry=registry)
    assert report.score == 100
    assert "boom" in report.checks_failed["custom.crash"]
    assert report.to_dict()["checks_failed"]


def test_a_provider_plugin_with_its_own_rules(registry):
    class Orange(Provider):
        name = "orange"
        title = "Orange"
        domains = ("orange.fr", "wanadoo.fr")
        severity_overrides = {
            "headers.from.no_*": Severity.MAJOR,
            "headers.from.no_display_name": Severity.CRITICAL,
        }
        ignored = ("dns.*",)
        recommendation_overrides = {"headers.from.no_display_name": "Orange wants a display name."}

        def checks(self, ctx):
            if len(ctx.raw) > 100:
                yield self.finding("big", Severity.MINOR, "Big enough")

    register_provider(Orange, registry=registry)
    raw = dkim_signed(to_bytes(make(headers={"From": f"orders@{DOMAIN}"})))
    report = analyze(
        raw, mail_from=f"b@{DOMAIN}", now=NOW, rcpt_tos=["x@wanadoo.fr"], registry=registry
    )
    assert report.recipient_providers == ["orange"]
    card = report.providers["orange"]
    assert severity_of(report, "headers.from.no_display_name", "orange") == "critical"
    assert "dns.skipped" not in {f.code for f in card.findings}
    assert "orange.big" in {f.code for f in card.findings}
    assert (
        next(f for f in card.findings if f.code == "headers.from.no_display_name").recommendation
        == "Orange wants a display name."
    )
    assert card.title == "Orange"
    assert card.score <= 40


def test_override_patterns_prefer_exact_and_longest_match():
    from poubelmail.quality.providers.base import _lookup

    table = {"a.*": 1, "a.b.*": 2, "a.b.c": 3}
    assert _lookup(table, "a.b.c") == 3
    assert _lookup(table, "a.b.d") == 2
    assert _lookup(table, "a.x") == 1
    assert _lookup(table, "z") is None


def test_registry_rejects_duplicates_and_nameless_providers(registry):
    with pytest.raises(ValueError, match="already registered"):
        registry.add_provider(registry.providers["gmail"])
    with pytest.raises(ValueError, match="needs a name"):
        registry.add_provider(Provider())
    with pytest.raises(ValueError, match="already registered"):
        registry.add_check(next(iter(registry.checks.values())))
    registry.remove_provider("gmail")
    registry.remove_check("dns.skipped")
    assert "gmail" not in registry.providers
    assert "dns.skipped" not in registry.checks


def test_register_object_accepts_what_entry_points_expose(registry):
    class Mine(Provider):
        name = "mine"

    @check("mine.check", category="x", registry=Registry())
    def mine(ctx):
        return ()

    registry.register_object(Mine)
    registry.register_object(Mine())
    registry.register_object(mine)
    registry.register_object(object())  # modules and the like are ignored
    assert "mine" in registry.providers
    assert "mine.check" in registry.checks


def test_entry_points_are_loaded_and_a_broken_one_is_skipped(registry, monkeypatch):
    import importlib.metadata as md

    class Good:
        name = "good"

        def load(self):
            class Extra(Provider):
                name = "extra"

            return Extra

    class Bad:
        name = "bad"

        def load(self):
            raise ImportError("nope")

    monkeypatch.setattr(
        md, "entry_points", lambda group: [Good(), Bad()] if group.endswith("providers") else []
    )
    loaded = registry.load_entry_points()
    assert loaded == ["good"]
    assert "extra" in registry.providers


def test_plugin_modules_are_imported(registry, tmp_path, monkeypatch):
    (tmp_path / "my_quality_plugin.py").write_text(
        "from poubelmail.quality import Provider, register_provider\n"
        "@register_provider\n"
        "class Mine(Provider):\n    name = 'plugin-from-module'\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    registry.load_modules(["my_quality_plugin"])
    assert "plugin-from-module" in default_registry.providers
    default_registry.remove_provider("plugin-from-module")
    with pytest.raises(ImportError):
        registry.load_modules(["no_such_quality_plugin"])


def test_mail_context_basics():
    ctx = MailContext(clean_raw(html="<p>x</p>"), mail_from="a@b.org", rcpt_tos=["c@d.org"])
    assert ctx.header("subject") == "Your order 1234 has shipped"
    assert ctx.from_domain == DOMAIN
    assert ctx.envelope_domain == "b.org"
    assert ctx.header_lines("DKIM-Signature")
    assert ctx.header("nope") is None
    with pytest.raises(ValueError, match="mail_type"):
        MailContext(b"", mail_type="weird")


def test_garbage_input_never_raises():
    for raw in (
        b"",
        b"\x00\xff\xfe",
        b"no headers at all",
        b"From: \r\n\r\n",
        b"Subject: \xff\r\n\r\n\xff",
    ):
        report = analyze(raw, now=NOW)
        assert 0 <= report.score <= 100
        assert not report.checks_failed, (raw, report.checks_failed)


def test_quality_box_names():
    for box in ("quality", "Quality", "quality1", "quality-gmail", "quality.x", "quality_x"):
        assert is_quality_box(box)
    for box in ("qualityteam", "alice", "myquality", "qualit"):
        assert not is_quality_box(box)


# ---------------------------------------------------------------------------- DNS


class FakeResolver:
    def __init__(self, txt=None, mx=None, addresses=None, ptr=None, fail=()):
        self.records = txt or {}
        self.mx_records = mx if mx is not None else {DOMAIN: ["mx." + DOMAIN]}
        self.addr = addresses or {}
        self.ptrs = ptr or {}
        self.fail = fail

    def txt(self, name):
        if "txt" in self.fail:
            raise DnsLookupError("timeout")
        return list(self.records.get(name, []))

    def mx(self, name):
        return list(self.mx_records.get(name, []))

    def addresses(self, name):
        return list(self.addr.get(name, []))

    def ptr(self, ip):
        return list(self.ptrs.get(ip, []))


GOOD_DNS = {
    DOMAIN: [f"v=spf1 include:_spf.{DOMAIN} -all"],
    f"_dmarc.{DOMAIN}": [f"v=DMARC1; p=reject; rua=mailto:d@{DOMAIN}"],
    f"s1._domainkey.{DOMAIN}": ["v=DKIM1; k=rsa; p=" + "A" * 392],
}


def dns_codes(resolver, raw=None, **kwargs):
    # The DNS checks belong to the "external" section (the experimental DKIM decryption would
    # rightly reject the fake signature of the test messages).
    kwargs.setdefault("settings", QualitySettings(sections=("email", "external")))
    report = run(raw or clean_raw(), dns=resolver, **kwargs)
    assert report.dns_enabled
    return report, codes(report)


def test_dns_is_skipped_offline_and_a_good_setup_is_clean():
    assert "dns.skipped" in codes(run(clean_raw()))
    report, found = dns_codes(FakeResolver(txt=GOOD_DNS))
    assert "dns.skipped" not in found
    assert not [c for c in found if c.startswith("dns.")], found
    assert report.score == 100


@pytest.mark.parametrize(
    ("record", "code", "severity"),
    [
        (None, "dns.spf.missing", "major"),
        (["v=spf1 -all", "v=spf1 +all"], "dns.spf.multiple", "critical"),
        (["v=spf1 ip4:1.2.3.4"], "dns.spf.no_all", "major"),
        (["v=spf1 ip4:1.2.3.4 +all"], "dns.spf.permissive", "critical"),
        (["v=spf1 ip4:1.2.3.4 ?all"], "dns.spf.permissive", "major"),
        (["v=spf1 ptr -all"], "dns.spf.ptr", "minor"),
        (
            ["v=spf1 " + " ".join(f"include:i{n}.org" for n in range(11)) + " -all"],
            "dns.spf.too_many_lookups",
            "major",
        ),
    ],
)
def test_spf(record, code, severity):
    txt = dict(GOOD_DNS)
    if record is None:
        del txt[DOMAIN]
    else:
        txt[DOMAIN] = record
    report, _ = dns_codes(FakeResolver(txt=txt))
    assert severity_of(report, code) == severity


def test_spf_softfail_is_accepted():
    txt = {**GOOD_DNS, DOMAIN: ["v=spf1 ip4:1.2.3.4 ~all"]}
    assert not [c for c in dns_codes(FakeResolver(txt=txt))[1] if c.startswith("dns.spf")]


@pytest.mark.parametrize(
    ("record", "code", "severity"),
    [
        (None, "dns.dmarc.missing", "major"),
        ("v=DMARC1; rua=mailto:d@x.org", "dns.dmarc.invalid", "major"),
        ("v=DMARC1; p=none; rua=mailto:d@x.org", "dns.dmarc.monitoring_only", "minor"),
        ("v=DMARC1; p=reject; pct=50; rua=mailto:d@x.org", "dns.dmarc.partial", "minor"),
        ("v=DMARC1; p=reject", "dns.dmarc.no_reports", "minor"),
    ],
)
def test_dmarc(record, code, severity):
    txt = dict(GOOD_DNS)
    del txt[f"_dmarc.{DOMAIN}"]
    if record:
        txt[f"_dmarc.{DOMAIN}"] = [record]
    report, _ = dns_codes(FakeResolver(txt=txt))
    assert severity_of(report, code) == severity


def test_dmarc_is_found_on_the_parent_domain():
    raw = dkim_signed(to_bytes(make(headers={"From": f"Shop <o@news.{DOMAIN}>"})))
    txt = {k: v for k, v in GOOD_DNS.items() if not k.startswith("_dmarc")}
    txt[f"_dmarc.{DOMAIN}"] = ["v=DMARC1; p=reject; rua=mailto:d@x.org"]
    txt[f"news.{DOMAIN}"] = GOOD_DNS[DOMAIN]
    _, found = dns_codes(
        FakeResolver(txt=txt, mx={f"news.{DOMAIN}": ["mx"], DOMAIN: ["mx"]}),
        raw,
        mail_from=f"b@news.{DOMAIN}",
    )
    assert "dns.dmarc.missing" not in found


@pytest.mark.parametrize(
    ("record", "code", "severity"),
    [
        (None, "dns.dkim.key_missing", "critical"),
        ("v=DKIM1; k=rsa; p=", "dns.dkim.key_revoked", "critical"),
        ("v=DKIM1; t=y; p=" + "A" * 392, "dns.dkim.testing", "major"),
        ("v=DKIM1; p=" + "A" * 216, "dns.dkim.key_weak", "minor"),
        ("v=DKIM1; p=" + "A" * 120, "dns.dkim.key_too_short", "major"),
    ],
)
def test_dkim_keys(record, code, severity):
    txt = dict(GOOD_DNS)
    del txt[f"s1._domainkey.{DOMAIN}"]
    if record:
        txt[f"s1._domainkey.{DOMAIN}"] = [record]
    report, _ = dns_codes(FakeResolver(txt=txt))
    assert severity_of(report, code) == severity
    if code == "dns.dkim.key_too_short":
        assert severity_of(report, code, "gmail") == "critical"


def test_rsa_key_size_estimate():
    assert rsa_key_bits("A" * 120) == 512
    assert rsa_key_bits("A" * 216) == 1024
    assert rsa_key_bits("A" * 392) == 2048
    assert rsa_key_bits("A" * 800) == 4096
    assert rsa_key_bits("A") is None


def test_sender_domains_need_mx():
    resolver = FakeResolver(txt=GOOD_DNS, mx={})
    report, _ = dns_codes(resolver, mail_from="b@bounces.example.org")
    assert severity_of(report, "dns.from_domain.no_mx") == "major"
    assert severity_of(report, "dns.envelope_domain.no_mx") == "minor"
    ok = FakeResolver(txt=GOOD_DNS, mx={}, addresses={DOMAIN: ["1.2.3.4"]})
    assert "dns.from_domain.no_mx" not in dns_codes(ok)[1]


def test_reverse_dns_of_the_sending_ip():
    received = b"Received: from mail.shop-example.io ([8.8.4.4]) by p.test with ESMTPS; x\r\n"
    raw = received + clean_raw()
    missing = run(raw, dns=FakeResolver(txt=GOOD_DNS))
    assert severity_of(missing, "dns.ptr.missing") == "major"
    assert severity_of(missing, "dns.ptr.missing", "gmail") == "major"
    mismatch = run(raw, dns=FakeResolver(txt=GOOD_DNS, ptr={"8.8.4.4": ["host.other.org"]}))
    assert severity_of(mismatch, "dns.ptr.mismatch") == "major"
    fine = run(
        raw,
        dns=FakeResolver(
            txt=GOOD_DNS, ptr={"8.8.4.4": ["h.x.org"]}, addresses={"h.x.org": ["8.8.4.4"]}
        ),
    )
    assert not [c for c in codes(fine) if c.startswith("dns.ptr")]
    private = run(
        b"Received: from a.b.c ([10.0.0.1]) by p.test with ESMTP; x\r\n" + clean_raw(),
        dns=FakeResolver(txt=GOOD_DNS),
    )
    assert not [c for c in codes(private) if c.startswith("dns.ptr")]


def test_dns_failures_are_reported_not_raised():
    report = run(clean_raw(), dns=FakeResolver(fail=("txt",)))
    assert severity_of(report, "dns.lookup_failed") == "minor"


def test_bulk_without_dmarc_is_critical_for_the_big_providers():
    txt = {k: v for k, v in GOOD_DNS.items() if "_dmarc" not in k}
    report = run(clean_raw(), dns=FakeResolver(txt=txt), mail_type="bulk")
    assert severity_of(report, "dns.dmarc.missing") == "major"
    for name in ("gmail", "icloud", "outlook", "yahoo"):
        assert severity_of(report, "dns.dmarc.missing", name) == "critical"


def test_dnspython_resolver_maps_errors(monkeypatch):
    dns = pytest.importorskip("dns.resolver")
    resolver = DnsPythonResolver(timeout=0.1)

    def fake_resolve(name, rdtype):
        if name == "gone.example":
            raise dns.NXDOMAIN
        if name == "slow.example":
            raise dns.LifetimeTimeout
        return []

    monkeypatch.setattr(resolver._resolver, "resolve", fake_resolve)
    assert resolver.txt("gone.example") == []
    assert resolver.mx("other.example") == []
    with pytest.raises(DnsLookupError):
        resolver.txt("slow.example")


def test_dnspython_missing_gives_a_clear_error(monkeypatch):
    import builtins

    real = builtins.__import__

    def fake(name, *args, **kwargs):
        if name.startswith("dns"):
            raise ImportError(name)
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(RuntimeError, match="quality-dns"):
        DnsPythonResolver()


class TestCheckResults:
    """``report.checks``: the outcome of every registered check."""

    @staticmethod
    def registry(**funcs):
        from poubelmail.quality import Check

        reg = Registry()
        for check_id, func in funcs.items():
            reg.add_check(Check(check_id, "test", f"desc of {check_id}", func))
        return reg

    def test_every_registered_check_has_a_result(self):
        report = analyze(clean_raw(), mail_from=f"a@{DOMAIN}", now=NOW)
        assert [c.id for c in report.checks] == list(default_registry.checks)
        assert {c.status for c in report.checks} <= {"success", "fail", "skipped"}

    def test_fail_means_a_minor_or_worse_finding(self):
        reg = self.registry(
            t_info=lambda ctx: [finding(Severity.INFO, "t.i")],
            t_minor=lambda ctx: [finding(Severity.MINOR, "t.m")],
            t_none=lambda ctx: [],
        )
        report = analyze(clean_raw(), registry=reg, providers=[])
        by_id = {c.id: c for c in report.checks}
        assert by_id["t_info"].status == "success"
        assert by_id["t_info"].codes == ("t.i",)
        assert by_id["t_minor"].status == "fail"
        assert by_id["t_minor"].severity is Severity.MINOR
        assert by_id["t_none"].passed
        assert report.to_dict()["checks_summary"] == {
            "success": 2,
            "fail": 1,
            "error": 0,
            "skipped": 0,
        }

    def test_crashed_and_disabled_checks(self):
        def boom(ctx):
            raise RuntimeError("nope")

        reg = self.registry(t_boom=boom, t_off=lambda ctx: [finding(Severity.MINOR, "t.m")])
        settings = QualitySettings(disabled_checks=["t_off"])
        report = analyze(clean_raw(), registry=reg, providers=[], settings=settings)
        by_id = {c.id: c for c in report.checks}
        assert by_id["t_boom"].status == "error"
        assert "nope" in by_id["t_boom"].error
        assert by_id["t_off"].status == "skipped"
        assert by_id["t_off"].to_dict()["passed"] is False

    def test_settings_are_applied_to_the_status(self):
        reg = self.registry(
            t_a=lambda ctx: [finding(Severity.MINOR, "t.m")],
            t_b=lambda ctx: [finding(Severity.MINOR, "t.n")],
        )
        settings = QualitySettings(ignored_codes=["t.m"], severity_overrides={"t.n": Severity.INFO})
        report = analyze(clean_raw(), registry=reg, providers=[], settings=settings)
        assert [c.status for c in report.checks] == ["success", "success"]
