"""Per-user quality settings: storage, API, analysis and SMTP reply."""

from __future__ import annotations

import sqlite3

import pytest

from poubelmail.quality import QualitySettings, Severity, ensure_plugins
from poubelmail.storage import Storage
from poubelmail_client import PoubelmailError
from quality_helpers import codes, make, run, severity_of


@pytest.fixture
def http(server):
    return server.web.app.test_client()


@pytest.fixture
def storage():
    return Storage()


class TestSettings:
    def test_defaults_roundtrip(self):
        data = QualitySettings().to_dict()
        assert data["mail_type"] is None
        assert data["dns"] is None
        assert QualitySettings.from_dict(data).to_dict() == data

    def test_full_roundtrip(self):
        src = {
            "disabled_checks": ["content.links"],
            "ignored_codes": ["a.b"],
            "severity_overrides": {"x.*": "major"},
            "mail_type": "BULK",
            "providers": ["Gmail"],
            "min_severity": "minor",
            "dns": False,
        }
        s = QualitySettings.from_dict(src, ensure_plugins())
        assert s.mail_type == "bulk"
        assert s.providers == ["gmail"]
        assert s.dns is False
        assert s.min_severity is Severity.MINOR
        assert s.to_dict()["severity_overrides"] == {"x.*": "major"}

    @pytest.mark.parametrize(
        "bad",
        [
            [],
            {"nope": 1},
            {"disabled_checks": 3},
            {"disabled_checks": ["unknown.check"]},
            {"providers": ["nobody"]},
            {"severity_overrides": ["x"]},
            {"severity_overrides": {"a": "huge"}},
            {"mail_type": "weird"},
            {"mail_type": 3},
            {"min_severity": "huge"},
            {"dns": "yes"},
        ],
    )
    def test_invalid(self, bad):
        with pytest.raises(ValueError, match=r".+"):
            QualitySettings.from_dict(bad, ensure_plugins())

    def test_comma_separated_string(self):
        assert QualitySettings.from_dict({"ignored_codes": "a, b,,a"}).ignored_codes == ["a", "b"]

    def test_patterns(self):
        s = QualitySettings.from_dict(
            {"severity_overrides": {"auth.*": "minor", "auth.dkim.*": "critical"}}
        )
        assert s.check_enabled("anything")
        assert s._override("auth.spf.missing") is Severity.MINOR
        assert s._override("auth.dkim.missing") is Severity.CRITICAL
        assert s._override("other") is None


class TestEngine:
    def test_disabled_check_does_not_run(self):
        raw = make(drop=("Message-ID",)).as_bytes()
        assert "headers.message_id.missing" in codes(run(raw))
        report = run(raw, settings=QualitySettings(disabled_checks=["headers.*"]))
        assert "headers.message_id.missing" not in codes(report)
        assert report.checks_disabled
        assert report.to_dict()["checks_disabled"] == report.checks_disabled

    def test_ignored_and_overridden_codes(self):
        raw = make(drop=("Message-ID",)).as_bytes()
        settings = QualitySettings(
            ignored_codes=["headers.message_id.missing"],
            severity_overrides={"auth.dkim.missing": Severity.INFO},
        )
        report = run(raw, settings=settings)
        assert "headers.message_id.missing" not in codes(report, "gmail")
        assert severity_of(report, "auth.dkim.missing") == "info"
        assert severity_of(report, "auth.dkim.missing", "gmail") == "info"


class TestStorage:
    def test_quality_persisted_and_kept(self, storage):
        storage.set_user("quality", 1000, {"ignored_codes": ["x"]})
        assert storage.get_user_quality("quality") == {"ignored_codes": ["x"]}
        storage.set_user("quality", 2000)  # None keeps the settings
        assert storage.get_user_quality("quality") == {"ignored_codes": ["x"]}
        storage.set_user("quality", 2000, {})
        assert storage.get_user_quality("quality") == {}
        assert storage.get_user_quality("nobody") == {}
        assert storage.list_users()[0]["quality"] == {}

    def test_migration_of_an_old_database(self, tmp_path):
        path = str(tmp_path / "old.db")
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE users (name TEXT PRIMARY KEY, max_size INTEGER NOT NULL, "
            "created_at REAL NOT NULL)"
        )
        conn.execute("INSERT INTO users VALUES ('bob', 10, 1.0)")
        conn.commit()
        conn.close()
        old = Storage(path)
        assert old.get_user_quality("bob") == {}
        assert old.get_user_max_size("bob") == 10


class TestApi:
    def test_create_with_quality(self, http):
        r = http.post(
            "/api/users",
            json={"name": "quality-a", "quality": {"disabled_checks": ["content.links"]}},
        )
        assert r.status_code == 201
        assert r.get_json()["quality"]["disabled_checks"] == ["content.links"]
        assert r.get_json()["special"] == "quality"
        assert http.get("/api/users/quality-a").get_json()["quality"]["disabled_checks"] == [
            "content.links"
        ]

    def test_invalid_quality_is_400(self, http):
        for bad in ({"disabled_checks": ["nope"]}, "text", {"zzz": 1}):
            r = http.post("/api/users", json={"name": "q", "quality": bad})
            assert r.status_code == 400
        assert http.get("/api/users").get_json() == []

    def test_put_keeps_quality_when_absent(self, http):
        http.post("/api/users", json={"name": "q", "quality": {"mail_type": "bulk"}})
        r = http.put("/api/users/q", json={"max_size": 5000})
        assert r.status_code == 200
        assert r.get_json()["quality"]["mail_type"] == "bulk"
        r = http.put("/api/users/q", json={"quality": None})
        assert r.get_json()["quality"]["mail_type"] is None

    def test_patch(self, http):
        assert http.patch("/api/users/ghost", json={}).status_code == 404
        http.post("/api/users", json={"name": "q", "max_size": 7000, "quality": {"dns": True}})
        r = http.patch("/api/users/q", json={"quality": {"mail_type": "bulk"}})
        body = r.get_json()
        assert body["max_size"] == 7000
        assert body["quality"]["dns"] is True
        assert body["quality"]["mail_type"] == "bulk"
        r = http.patch("/api/users/q", json={"max_size": "1M", "quality": {"dns": None}})
        assert r.get_json()["max_size"] == 1048576
        assert r.get_json()["quality"]["dns"] is None
        assert r.get_json()["quality"]["mail_type"] == "bulk"
        assert http.patch("/api/users/q", json={"max_size": "bad"}).status_code == 400

    def test_quality_subresource(self, http):
        assert http.get("/api/users/ghost/quality").status_code == 404
        assert http.put("/api/users/ghost/quality", json={}).status_code == 404
        http.post("/api/users", json={"name": "q", "max_size": 7000})
        assert http.get("/api/users/q/quality").get_json()["disabled_checks"] == []
        r = http.put("/api/users/q/quality", json={"ignored_codes": ["a"], "dns": False})
        assert r.get_json()["ignored_codes"] == ["a"]
        r = http.patch("/api/users/q/quality", json={"providers": ["gmail"]})
        assert r.get_json()["ignored_codes"] == ["a"]
        assert r.get_json()["providers"] == ["gmail"]
        r = http.put("/api/users/q/quality", json={"mail_type": "bulk"})
        assert r.get_json()["ignored_codes"] == []
        assert http.put("/api/users/q/quality", json={"bad": 1}).status_code == 400
        assert http.get("/api/users/q").get_json()["max_size"] == 7000

    def test_get_unknown_user(self, http):
        assert http.get("/api/users/ghost").status_code == 404

    def test_invalid_name_on_patch(self, http):
        assert http.patch("/api/users/a@b", json={}).status_code == 400

    def test_settings_applied_to_reports(self, http, smtp):
        http.put(
            "/api/users/quality",
            json={
                "quality": {
                    "ignored_codes": ["headers.message_id.missing"],
                    "providers": ["gmail"],
                    "mail_type": "bulk",
                    "min_severity": "major",
                }
            },
        )
        raw = make(drop=("Message-ID",)).as_bytes()
        smtp.sendmail("a@b.c", ["quality@example.com"], raw)
        msg_id = http.get("/api/boxes/quality").get_json()["messages"][0]["id"]
        q = http.get(f"/api/boxes/quality/id/{msg_id}/quality").get_json()
        assert list(q["providers"]) == ["gmail"]
        assert q["mail_type_requested"] == "bulk"
        assert "headers.message_id.missing" not in {f["code"] for f in q["findings"]}
        assert all(f["severity"] in ("major", "critical") for f in q["findings"])
        # the query string wins over the user settings
        q2 = http.get(f"/api/boxes/quality/id/{msg_id}/quality?provider=icloud&type=transactional")
        assert list(q2.get_json()["providers"]) == ["icloud"]
        assert q2.get_json()["mail_type_requested"] == "transactional"

    def test_analyze_for_a_user(self, http):
        raw = make(drop=("Message-ID",)).as_bytes()
        http.put("/api/users/quality", json={"quality": {"disabled_checks": ["headers.*"]}})
        r = http.post("/api/quality/analyze?user=quality", data=raw)
        assert "headers.message_id.missing" not in {f["code"] for f in r.get_json()["findings"]}
        r = http.post("/api/quality/analyze", data=raw)
        assert "headers.message_id.missing" in {f["code"] for f in r.get_json()["findings"]}


def test_smtp_reply_uses_the_user_settings(http, smtp):
    http.put("/api/users/quality", json={"quality": {"providers": ["gmail"], "dns": False}})
    smtp.ehlo()
    smtp.mail("a@b.c")
    smtp.rcpt("quality@example.com")
    code, reply = smtp.data(make().as_bytes())
    assert code == 250
    assert b"quality " in reply


def test_client_user_options(client):
    created = client.create_user("quality-c", max_size="2M", quality={"mail_type": "bulk"})
    assert created["quality"]["mail_type"] == "bulk"
    assert client.user("quality-c")["max_size"] == 2097152
    client.update_user("quality-c", quality={"dns": False})
    assert client.user_quality("quality-c")["mail_type"] == "bulk"
    assert client.user_quality("quality-c")["dns"] is False
    assert client.update_user("quality-c", max_size=4096)["max_size"] == 4096
    client.set_user_quality("quality-c", {"providers": ["gmail"]}, merge=True)
    assert client.user_quality("quality-c")["dns"] is False
    client.set_user_quality("quality-c", {"providers": ["gmail"]})
    assert client.user_quality("quality-c")["dns"] is None
    with pytest.raises(PoubelmailError):
        client.set_user_quality("quality-c", {"disabled_checks": ["nope"]})
