"""Sections of checks (email / external / experimental), the quality mailbox presets, and the
experimental detector of fake mail."""

from __future__ import annotations

import pytest

from poubelmail.quality import SECTIONS, QualitySettings, Registry, check, ensure_plugins
from poubelmail.quality.checks import experimental as exp
from poubelmail.quality.special import PRESETS, default_sections, settings_for_box
from quality_helpers import DOMAIN, clean_raw, codes, make, run, to_bytes

ALL = ("email", "external", "experimental")
CYR_A = chr(0x430)  # Cyrillic small a, which looks like the Latin one


@pytest.fixture
def http(server):
    return server.web.app.test_client()


def send(smtp, msg, rcpt):
    smtp.ehlo()
    smtp.mail(f"bounce@{DOMAIN}")
    smtp.rcpt(rcpt)
    code, reply = smtp.data(msg.as_bytes() if hasattr(msg, "as_bytes") else msg)
    assert code == 250, reply
    return reply.decode()


def fake_codes(msg, **kwargs):
    kwargs.setdefault("settings", QualitySettings(sections=["experimental"]))
    return codes(run(to_bytes(msg), **kwargs))


# ---------------------------------------------------------------------------- sections


class TestSections:
    def test_every_builtin_check_has_a_section(self):
        registry = ensure_plugins()
        by_section = {
            s: {c.id for c in registry.checks.values() if c.section == s} for s in SECTIONS
        }
        assert {"auth.dkim", "auth.alignment", "headers.transport", "dns.spf", "dns.mx"} <= (
            by_section["external"]
        )
        assert {"headers.from", "html.document", "mime.body", "content.links"} <= by_section[
            "email"
        ]
        assert {"fake.verdict", "fake.identity", "fake.language"} <= by_section["experimental"]
        assert sum(map(len, by_section.values())) == len(registry.checks)
        assert not any(i.startswith("dns.") for i in by_section["email"])

    def test_a_plugin_check_defaults_to_the_email_section(self):
        registry = Registry()

        @check("my.check", category="x", registry=registry)
        def mine(ctx):
            return ()

        assert registry.checks["my.check"].section == "email"

    def test_invalid_section_is_refused(self):
        with pytest.raises(ValueError, match="section"):
            check("x.y", category="x", section="nope")

    def test_sections_filter_the_checks(self):
        raw = clean_raw()
        email = run(raw, settings=QualitySettings(sections=["email"]))
        strict = run(raw, settings=QualitySettings(sections=["email", "external"]))
        everything = run(raw)
        assert "auth.dkim.missing" not in codes(email)
        assert "dns.skipped" not in codes(email)
        assert "dns.skipped" in codes(strict)
        assert email.checks_run < strict.checks_run < everything.checks_run
        assert "auth.dkim" in email.checks_disabled
        assert "fake.verdict" in strict.checks_disabled

    def test_settings_validation(self):
        assert QualitySettings.from_dict({"sections": ["Email", "external"]}).sections == [
            "email",
            "external",
        ]
        assert QualitySettings.from_dict({"sections": None}).sections is None
        assert QualitySettings.from_dict({}).to_dict()["sections"] is None
        with pytest.raises(ValueError, match="unknown section"):
            QualitySettings.from_dict({"sections": ["nope"]})

    def test_a_disabled_check_stays_disabled_inside_an_enabled_section(self):
        settings = QualitySettings(sections=list(ALL), disabled_checks=["auth.*"])
        report = run(to_bytes(make()), settings=settings)
        assert "auth.dkim.missing" not in codes(report)


class TestPresets:
    @pytest.mark.parametrize(
        ("box", "sections"),
        [
            ("quality", ("email",)),
            ("quality1", ("email",)),
            ("quality-gmail", ("email",)),
            ("QUALITY", ("email",)),
            ("quality-strict", ("email", "external")),
            ("quality-strict.team", ("email", "external")),
            ("quality-strict-foo", ("email", "external")),
            ("quality-strict-a-b", ("email", "external")),
            ("quality-exp-foo", ALL),
            ("quality-exp-strict", ALL),
            ("quality-strict-exp-x", ("email", "external")),
            ("Quality-Exp-Foo", ALL),
            ("quality-exp", ALL),
            ("quality-exp2", ALL),
            ("qualityteam", None),
            ("quality-strictly", ("email",)),
            ("alice", None),
        ],
    )
    def test_default_sections(self, box, sections):
        assert default_sections(box) == sections

    def test_the_presets_are_listed(self):
        assert [name for name, _ in PRESETS] == ["quality", "quality-strict", "quality-exp"]

    def test_stored_sections_win_over_the_name(self):
        assert settings_for_box("quality", {"sections": ["experimental"]}).sections == [
            "experimental"
        ]
        assert settings_for_box("quality-exp", {}).sections == list(ALL)
        assert settings_for_box("alice", {}).sections is None
        assert settings_for_box(None).sections is None

    def test_each_mailbox_runs_its_sections(self, smtp, http):
        for box in ("quality", "quality-strict", "quality-exp"):
            send(smtp, make(), f"{box}@example.com")
        reports = {
            box: http.get(f"/api/boxes/{box}/id/{i}/quality").get_json()
            for i, box in enumerate(("quality", "quality-strict", "quality-exp"), 1)
        }
        found = {box: {f["code"] for f in r["findings"]} for box, r in reports.items()}
        assert "auth.dkim.missing" not in found["quality"]
        assert "auth.dkim.missing" in found["quality-strict"]
        assert "auth.dkim.missing" in found["quality-exp"]
        assert reports["quality"]["checks_run"] < reports["quality-strict"]["checks_run"]
        assert reports["quality-strict"]["checks_run"] < reports["quality-exp"]["checks_run"]

    def test_suffixed_mailboxes_follow_their_prefix(self, smtp, http):
        boxes = ("quality-foo", "quality-strict-foo", "quality-exp-foo")
        for box in boxes:
            send(smtp, make(), f"{box}@example.com")
        runs = [
            http.get(f"/api/boxes/{box}/id/{i}/quality").get_json()["checks_run"]
            for i, box in enumerate(boxes, 1)
        ]
        assert runs[0] < runs[1] < runs[2]

    def test_the_smtp_reply_follows_the_preset(self, smtp):
        assert "major" in send(smtp, make(), "quality-strict@example.com")
        assert "0 major" in send(smtp, make(), "quality@example.com")

    def test_api_exposes_sections_and_presets(self, http):
        data = http.get("/api/quality/plugins").get_json()
        assert [s["name"] for s in data["sections"]] == list(SECTIONS)
        assert {c["section"] for c in data["checks"]} == set(SECTIONS)
        assert {p["mailbox"]: p["sections"] for p in data["presets"]}["quality-strict"] == [
            "email",
            "external",
        ]

    def test_users_show_their_effective_sections(self, http):
        http.post("/api/users", json={"name": "quality-strict"})
        user = http.get("/api/users/quality-strict").get_json()
        assert user["effective_sections"] == ["email", "external"]
        assert user["quality"]["sections"] is None
        r = http.patch("/api/users/quality-strict", json={"quality": {"sections": ["email"]}})
        assert r.get_json()["effective_sections"] == ["email"]
        r = http.patch("/api/users/quality-strict", json={"quality": {"sections": None}})
        assert r.get_json()["effective_sections"] == ["email", "external"]
        bad = http.patch("/api/users/quality-strict", json={"quality": {"sections": ["x"]}})
        assert bad.status_code == 400

    def test_analyze_endpoint_uses_the_user_preset(self, http):
        raw = to_bytes(make())
        everything = http.post("/api/quality/analyze", data=raw).get_json()
        as_quality = http.post("/api/quality/analyze?user=quality", data=raw).get_json()
        assert as_quality["checks_run"] < everything["checks_run"]


# ---------------------------------------------------------------------------- fake mail


def phish(**kwargs):
    headers = {"From": "PayPal Security <service@paypa1-secure.top>", "Subject": "Action required"}
    headers.update(kwargs.pop("headers", {}))
    return make(
        body=kwargs.pop(
            "body",
            "Dear customer,\n\nYour account will be suspended within 24 hours. "
            "Please verify your account and confirm your password.\n",
        ),
        headers=headers,
        **kwargs,
    )


class TestFakeDetector:
    def test_a_clean_message_has_no_sign_of_fakeness(self):
        found = fake_codes(make())
        assert not [c for c in found if c.startswith("fake.")]

    def test_a_phishing_message_is_a_very_probable_fake(self):
        html = (
            '<html><body><p>Dear customer,</p><p><a href="https://paypa1-secure.top/login">'
            "Log in to PayPal</a></p></body></html>"
        )
        found = fake_codes(phish(html=html))
        assert {
            "fake.display_name.brand",
            "fake.lookalike.sender",
            "fake.lookalike.link",
            "fake.links.brand_text",
            "fake.links.login_odd_tld",
            "fake.language.credentials",
            "fake.language.urgency",
            "fake.language.phishing_pattern",
            "fake.language.generic_greeting",
            "fake.verdict.likely_fake",
        } <= found

    def test_the_verdict_levels(self):
        weak = fake_codes(make(body="Dear customer,\n\nYour parcel left the warehouse.\n"))
        assert not [c for c in weak if c.startswith("fake.verdict")]
        scam = fake_codes(make(body="You have won the lottery! Claim your prize now.\n"))
        assert "fake.language.scam" in scam
        assert "fake.verdict.weak_signs" in scam
        suspicious = fake_codes(
            make(body="Please verify your account.\n", headers={"Reply-To": "boss@gmail.com"})
        )
        assert "fake.verdict.suspicious" in suspicious

    def test_fakeness_is_capped_and_summed(self):
        signals = [exp.Signal(exp.F("a", exp.S.INFO, "t"), 70)] * 2
        assert exp.fakeness(signals) == 100
        assert exp.fakeness([]) == 0

    def test_the_verdict_report_has_a_detail(self):
        report = run(to_bytes(phish()), settings=QualitySettings(sections=["experimental"]))
        verdict = next(f for f in report.overall.findings if f.code.startswith("fake.verdict"))
        assert verdict.detail.startswith("fakeness ")
        assert "fake.display_name.brand" in verdict.detail

    # -- identity

    def test_display_name_with_a_foreign_address(self):
        msg = make(headers={"From": '"support@paypal.com" <x@evil-shop.io>'})
        assert "fake.display_name.email" in fake_codes(msg)

    def test_display_name_with_the_senders_own_address_is_fine(self):
        msg = make(headers={"From": f'"orders@{DOMAIN}" <orders@{DOMAIN}>'})
        assert "fake.display_name.email" not in fake_codes(msg)

    def test_brand_display_name_from_the_real_domain_is_fine(self):
        msg = make(headers={"From": "PayPal <service@paypal.com>"})
        assert "fake.display_name.brand" not in fake_codes(msg)

    def test_french_brand_names(self):
        msg = make(headers={"From": "Crédit Agricole <info@banque-conseil.io>"})
        assert "fake.display_name.brand" in fake_codes(msg)

    def test_official_looking_name_on_a_free_mailbox(self):
        msg = make(headers={"From": "Customer Support <help.desk@gmail.com>"})
        assert "fake.from.freemail_role" in fake_codes(msg)

    def test_reply_to(self):
        assert "fake.reply_to.freemail" in fake_codes(make(headers={"Reply-To": "a@gmail.com"}))
        assert "fake.reply_to.mismatch" in fake_codes(make(headers={"Reply-To": "a@other.org"}))
        same = fake_codes(make(headers={"Reply-To": f"help@mail.{DOMAIN}"}))
        assert not [c for c in same if c.startswith("fake.reply_to")]

    # -- look-alikes

    @pytest.mark.parametrize(
        "domain",
        [
            "paypa1.com",
            "paypall.com",
            "rnicrosoft.com",
            "m1crosoft.com",
            "amaz0n.fr",
            "paypal-login.com",
        ],
    )
    def test_look_alike_domains(self, domain):
        assert "fake.lookalike.sender" in fake_codes(make(headers={"From": f"x@{domain}"}))

    @pytest.mark.parametrize(
        "domain", ["paypal.com", "mail.paypal.com", "amazon.fr", "apple.com", DOMAIN, "example.org"]
    )
    def test_genuine_domains_are_not_look_alikes(self, domain):
        assert "fake.lookalike.sender" not in fake_codes(make(headers={"From": f"x@{domain}"}))

    def test_brand_in_a_subdomain_of_a_foreign_domain(self):
        assert exp.impersonated_brand("paypal.com.evil.io") == "paypal"
        assert exp.impersonated_brand("secure.paypal.com") is None
        assert exp.impersonated_brand("127.0.0.1") is None
        assert exp.impersonated_brand("") is None

    def test_punycode_and_mixed_scripts(self):
        assert "fake.lookalike.punycode" in fake_codes(
            make(headers={"From": "x@xn--pypal-4ve.com"})
        )
        mixed = make(headers={"From": "x@p" + CYR_A + "ypal.com"})  # Cyrillic 'a'
        assert "fake.lookalike.mixed_script" in fake_codes(mixed)
        name = make(headers={"From": "P" + CYR_A + "yPal Team <x@" + DOMAIN + ">"})
        assert "fake.lookalike.display_name" in fake_codes(name)

    # -- links

    def test_dangerous_link_schemes(self):
        html = '<html><body><a href="javascript:alert(1)">open</a> hi there</body></html>'
        assert "fake.links.script_scheme" in fake_codes(make(html=html))

    def test_deep_subdomains(self):
        html = f'<html><body><a href="https://a.b.c.d.{DOMAIN}/x">open</a> text</body></html>'
        assert "fake.links.deep_subdomain" in fake_codes(make(html=html))

    def test_login_link_on_a_normal_tld_is_fine(self):
        html = f'<html><body><a href="https://{DOMAIN}/login">sign in</a> text</body></html>'
        assert "fake.links.login_odd_tld" not in fake_codes(make(html=html))

    def test_brand_link_to_the_real_site_is_fine(self):
        html = '<html><body><a href="https://www.paypal.com/signin">PayPal</a> text</body></html>'
        found = fake_codes(make(html=html))
        assert "fake.links.brand_text" not in found
        assert "fake.lookalike.link" not in found

    # -- language

    def test_french_phishing_vocabulary(self):
        body = (
            "Cher client,\n\nVotre compte sera suspendu sous 24h. "
            "Veuillez vérifier votre compte et mettez à jour vos informations.\n"
        )
        found = fake_codes(make(body=body))
        assert {
            "fake.language.credentials",
            "fake.language.urgency",
            "fake.language.generic_greeting",
        } <= found

    def test_qr_lure(self):
        assert "fake.language.qr_lure" in fake_codes(make(body="Scan the QR code to continue.\n"))

    # -- forgery

    def test_unrelated_domains(self):
        msg = make(headers={"From": "x@one-domain.io", "Message-ID": "<a@third-domain.net>"})
        assert "fake.forgery.domains_unrelated" in fake_codes(msg)

    def test_self_addressed_mail_from_another_server(self):
        msg = make(headers={"From": "victim@example.net", "To": "victim@example.net"})
        found = fake_codes(msg, rcpt_tos=["victim@example.net"])
        assert "fake.forgery.self_addressed" in found

    def test_sender_header_of_another_domain(self):
        msg = make(headers={"Sender": "bot@elsewhere.org"})
        assert "fake.forgery.sender_header" in fake_codes(msg)

    # -- attachments

    def test_html_attachment_and_password_protected_archive(self):
        files = [("invoice.html", b"<form></form>", "text/html")]
        assert "fake.attachments.html" in fake_codes(make(attachments=files))
        zipped = make(
            body="See the archive, the password is 1234.\n",
            attachments=[("docs.zip", b"PK\x03\x04", "application/zip")],
        )
        assert "fake.attachments.password_archive" in fake_codes(zipped)
        plain = make(attachments=[("docs.zip", b"PK\x03\x04", "application/zip")])
        assert "fake.attachments.password_archive" not in fake_codes(plain)


def test_the_experimental_checks_can_be_disabled_one_by_one():
    settings = QualitySettings(sections=["experimental"], disabled_checks=["fake.language"])
    found = codes(run(to_bytes(phish()), settings=settings))
    assert "fake.language.credentials" not in found
    assert "fake.display_name.brand" in found
