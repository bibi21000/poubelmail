"""REST API and web UI (Flask test client, messages inserted straight into the storage)."""

from __future__ import annotations

import time

import pytest

from conftest import make_message


@pytest.fixture
def http(server):
    return server.web.app.test_client()


@pytest.fixture
def add(server):
    def _add(box="alice", subject="Hi", sender="s@x.org", body="body", **kwargs):
        attachment = kwargs.pop("attachment", None)
        raw = make_message(
            subject=subject,
            sender=sender,
            to=f"{box}@x.org",
            body=body,
            html=kwargs.pop("html", None),
            attachment=attachment,
        ).as_bytes()
        return server.storage.add_message(
            box=box, mail_from=sender, rcpt_to=f"{box}@x.org", rcpt_tos=[f"{box}@x.org"],
            raw=raw, **kwargs,
        )  # fmt: skip

    return _add


class TestPages:
    def test_web_ui_is_served(self, http):
        response = http.get("/")
        assert response.status_code == 200
        assert b"poubelmail" in response.data
        response.close()

    def test_web_ui_has_the_smtp_auth_management(self, http):
        page = http.get("/")
        html = page.get_data(as_text=True)
        page.close()
        for hook in ('id="auths-btn"', 'id="auths-dialog"', 'id="auth-form"', "/api/auths"):
            assert hook in html

    @pytest.mark.parametrize(
        ("path", "magic"),
        [
            ("/logo.png", b"\x89PNG"),
            ("/favicon.png", b"\x89PNG"),
            ("/apple-touch-icon.png", b"\x89PNG"),
            ("/favicon.ico", b"\x00\x00\x01\x00"),
        ],
    )
    def test_logo_and_icons_are_served(self, http, path, magic):
        response = http.get(path)
        assert response.status_code == 200
        assert response.data.startswith(magic)
        response.close()
        html = http.get("/").get_data(as_text=True)
        assert 'rel="icon"' in html
        assert 'src="/logo.png"' in html

    def test_a_missing_icon_is_a_404_not_a_500(self, http, monkeypatch, tmp_path):
        monkeypatch.setattr("poubelmail.web.STATIC_DIR", tmp_path)
        assert http.get("/logo.png").status_code == 404

    def test_health(self, http):
        data = http.get("/health").get_json()
        assert data["status"] == "ok"
        assert data["max_size"] == 102400
        assert data["retention_days"] == 30
        assert data["max_messages"] == 200


class TestBoxes:
    def test_list_boxes(self, http, add):
        add("alice")
        add("alice")
        add("bob")
        boxes = {b["name"]: b for b in http.get("/api/boxes").get_json()}
        assert boxes["alice"]["count"] == 2
        assert boxes["bob"]["count"] == 1

    def test_list_messages_of_a_box(self, http, add):
        add(subject="first")
        add(subject="second")
        data = http.get("/api/alice").get_json()
        assert data["box"] == "alice"
        assert data["count"] == 2
        assert [m["subject"] for m in data["messages"]] == ["second", "first"]  # newest first
        first = data["messages"][0]
        assert {"id", "from", "to", "subject", "received_at", "size", "attachments"} <= set(first)

    def test_box_lookup_is_case_insensitive(self, http, add):
        add("alice")
        assert http.get("/api/ALICE").get_json()["count"] == 1

    def test_unknown_box_is_empty_not_an_error(self, http):
        assert http.get("/api/nobody").get_json()["count"] == 0

    def test_clear_box(self, http, add):
        add()
        add()
        assert http.delete("/api/alice").get_json()["deleted"] == 2
        assert http.get("/api/alice").get_json()["count"] == 0

    @pytest.mark.parametrize("name", ["boxes", "auths", "users", "logs"])
    def test_reserved_names_are_reachable_through_the_unambiguous_route(self, http, add, name):
        add(name, subject="reserved")
        data = http.get(f"/api/boxes/{name}").get_json()
        assert [m["subject"] for m in data["messages"]] == ["reserved"]

    def test_search_filters(self, http, add):
        add(subject="Invoice", sender="billing@shop.com", body="total 10")
        add(subject="Welcome", sender="noreply@app.io", body="hello there")
        assert http.get("/api/alice?q=hello").get_json()["count"] == 1
        assert (
            http.get("/api/alice?from=shop.com").get_json()["messages"][0]["subject"] == "Invoice"
        )
        assert http.get("/api/alice?subject=welc").get_json()["count"] == 1
        assert http.get("/api/alice?to=alice@").get_json()["count"] == 2
        assert http.get("/api/alice?q=nothing").get_json()["count"] == 0

    def test_since_filter_accepts_epoch_and_iso(self, http, add):
        now = time.time()
        add(subject="old", received_at=now - 3600)
        add(subject="new", received_at=now - 5)
        epoch = http.get(f"/api/alice?since={now - 60}").get_json()
        assert [m["subject"] for m in epoch["messages"]] == ["new"]
        iso = http.get("/api/alice", query_string={"since": "2000-01-01T00:00:00Z"}).get_json()
        assert iso["count"] == 2
        naive = http.get("/api/alice", query_string={"since": "2000-01-01T00:00:00"}).get_json()
        assert naive["count"] == 2

    def test_since_id_for_polling(self, http, add):
        first = add(subject="first")
        add(subject="second")
        data = http.get(f"/api/alice?since_id={first}").get_json()
        assert [m["subject"] for m in data["messages"]] == ["second"]

    def test_order_limit_and_kind(self, http, add, server):
        for i in range(4):
            add(subject=f"m{i}")
        server.storage.add_rejection(
            sender="s@x.org", box="alice", rcpt_to="n@x", code=550, reply="x"
        )
        data = http.get("/api/alice?order=asc&limit=2&kind=message").get_json()
        assert [m["subject"] for m in data["messages"]] == ["m0", "m1"]
        assert http.get("/api/alice?kind=rejected").get_json()["count"] == 1

    @pytest.mark.parametrize("query", ["since=yesterday", "order=sideways", "kind=other"])
    def test_bad_parameters_return_400(self, http, query):
        response = http.get(f"/api/alice?{query}")
        assert response.status_code == 400
        assert "error" in response.get_json()


class TestMessage:
    def test_get_by_subject_returns_headers(self, http, add):
        add(subject="Welcome aboard", sender="noreply@app.io", body="hello")
        data = http.get("/api/alice/Welcome%20aboard").get_json()
        assert data["subject"] == "Welcome aboard"
        assert data["text"].strip() == "hello"
        assert data["headers_map"]["from"] == "noreply@app.io"
        assert ["Subject", "Welcome aboard"] in [[h["name"], h["value"]] for h in data["headers"]]
        assert "Subject: Welcome aboard" in data["raw"]

    def test_get_by_subject_is_case_insensitive_and_returns_the_newest(self, http, add):
        add(subject="Same", body="one")
        add(subject="Same", body="two")
        assert http.get("/api/alice/same").get_json()["text"].strip() == "two"
        assert http.get("/api/alice/same?index=1").get_json()["text"].strip() == "one"
        assert http.get("/api/alice/same?index=2").status_code == 404

    def test_subject_with_slash_and_unicode(self, http, add):
        add(subject="Facture 2024/12 — réglée")
        response = http.get("/api/alice/Facture%202024%2F12%20%E2%80%94%20r%C3%A9gl%C3%A9e")
        assert response.status_code == 200
        assert response.get_json()["subject"] == "Facture 2024/12 — réglée"

    def test_unknown_subject_is_404(self, http, add):
        add(subject="Something")
        response = http.get("/api/alice/Other")
        assert response.status_code == 404
        assert "error" in response.get_json()

    def test_get_by_id_and_raw_format(self, http, add):
        message_id = add(subject="By id")
        assert http.get(f"/api/alice/id/{message_id}").get_json()["subject"] == "By id"
        raw = http.get(f"/api/alice/id/{message_id}?format=raw")
        assert raw.mimetype == "message/rfc822"
        assert raw.data.startswith(b"Subject: By id")

    def test_message_belongs_to_its_box(self, http, add):
        message_id = add("alice")
        assert http.get(f"/api/bob/id/{message_id}").status_code == 404

    def test_delete_message(self, http, add):
        message_id = add()
        assert http.delete(f"/api/alice/id/{message_id}").status_code == 200
        assert http.delete(f"/api/alice/id/{message_id}").status_code == 404

    def test_html_and_text_parts(self, http, add):
        message_id = add(html="<p>rich</p>", body="plain")
        data = http.get(f"/api/alice/id/{message_id}").get_json()
        assert data["text"].strip() == "plain"
        assert "<p>rich</p>" in data["html"]

    def test_attachment_download(self, http, add):
        message_id = add(attachment=("data.bin", b"\x00\x01binary", "application/octet-stream"))
        listing = http.get(f"/api/alice/id/{message_id}").get_json()
        assert listing["attachments"] == [
            {
                "index": 0,
                "filename": "data.bin",
                "content_type": "application/octet-stream",
                "size": 8,
            }
        ]
        response = http.get(f"/api/alice/id/{message_id}/attachment/0")
        assert response.status_code == 200
        assert response.data == b"\x00\x01binary"
        assert "data.bin" in response.headers["Content-Disposition"]
        assert http.get(f"/api/alice/id/{message_id}/attachment/1").status_code == 404
        assert http.get("/api/alice/id/999/attachment/0").status_code == 404

    def test_multiple_attachments_are_indexed(self, http, server):
        msg = make_message(attachment=("a.txt", b"AAA", "text/plain"))
        msg.add_attachment(b"BBBB", maintype="text", subtype="plain", filename="b.txt")
        message_id = server.storage.add_message(
            box="alice",
            mail_from="s@x",
            rcpt_to="alice@x",
            rcpt_tos=["alice@x"],
            raw=msg.as_bytes(),
        )
        assert http.get(f"/api/alice/id/{message_id}/attachment/0").data == b"AAA"
        assert http.get(f"/api/alice/id/{message_id}/attachment/1").data == b"BBBB"


class TestUsers:
    def test_create_user_with_default_limit(self, http):
        response = http.post("/api/users", json={"name": "Bob"})
        assert response.status_code == 201
        body = response.get_json()
        assert (body["name"], body["max_size"], body["created"]) == ("bob", 102400, True)
        assert body["quality"]["disabled_checks"] == []

    def test_create_user_with_a_limit(self, http):
        assert http.post("/api/users", json={"name": "bob", "max_size": "1M"}).status_code == 201
        assert (
            http.post("/api/users", json={"name": "carl", "max_size": 5000}).get_json()["max_size"]
            == 5000
        )
        users = {u["name"]: u["max_size"] for u in http.get("/api/users").get_json()}
        assert users == {"bob": 1048576, "carl": 5000}

    def test_update_user(self, http):
        http.post("/api/users", json={"name": "bob"})
        response = http.put("/api/users/bob", json={"max_size": "2k"})
        assert response.status_code == 200
        assert response.get_json()["max_size"] == 2048
        assert response.get_json()["created"] is False

    def test_user_appears_in_boxes(self, http):
        http.post("/api/users", json={"name": "bob", "max_size": "3k"})
        boxes = {b["name"]: b for b in http.get("/api/boxes").get_json()}
        assert boxes["bob"]["max_size"] == 3072

    @pytest.mark.parametrize(
        "body",
        [{}, {"name": ""}, {"name": "a@b"}, {"name": "a/b"}, {"name": "x", "max_size": "nope"},
         {"name": "x", "max_size": -5}],
    )  # fmt: skip
    def test_invalid_user_is_rejected(self, http, body):
        assert http.post("/api/users", json=body).status_code == 400

    def test_delete_user(self, http):
        http.post("/api/users", json={"name": "bob"})
        assert http.delete("/api/users/bob").status_code == 200
        assert http.delete("/api/users/bob").status_code == 404


class TestAuths:
    def test_auth_lifecycle(self, http):
        assert http.post("/api/auths", json={"username": "u", "password": "p"}).status_code == 201
        assert http.post("/api/auths", json={"username": "u", "password": "q"}).status_code == 200
        data = http.get("/api/auths").get_json()
        assert [a["username"] for a in data["auths"]] == ["u"]
        assert "password" not in str(data)
        assert data["auth_port"] > 0
        assert data["auth_defined"] is True
        assert http.put("/api/auths/v", json={"password": "p"}).status_code == 201
        assert http.delete("/api/auths/u").status_code == 200
        assert http.delete("/api/auths/u").status_code == 404

    @pytest.mark.parametrize(
        "body", [{}, {"username": "u"}, {"password": "p"}, {"username": "", "password": "p"}]
    )
    def test_invalid_credentials_are_rejected(self, http, body):
        assert http.post("/api/auths", json=body).status_code == 400

    def test_form_encoded_bodies_are_accepted(self, http):
        response = http.post("/api/auths", data={"username": "u", "password": "p"})
        assert response.status_code == 201


class TestRepeatedHeaders:
    def test_a_header_repeated_twice_or_more_is_exposed_as_a_list(self, http, server):
        raw = (
            b"Subject: repeated\r\nFrom: s@x.org\r\nTo: alice@x.org\r\n"
            b"X-Tag: one\r\nX-Tag: two\r\nX-Tag: three\r\nX-Single: only\r\n\r\nbody"
        )
        server.storage.add_message(
            box="alice", mail_from="s@x.org", rcpt_to="alice@x.org",
            rcpt_tos=["alice@x.org"], raw=raw,
        )  # fmt: skip
        headers = http.get("/api/alice/repeated").get_json()["headers_map"]
        assert headers["x-tag"] == ["one", "two", "three"]
        assert headers["x-single"] == "only"


def test_stopping_a_web_server_that_never_started_is_harmless(server):
    from poubelmail.web import WebServer

    WebServer(server.storage, server.config).stop()
