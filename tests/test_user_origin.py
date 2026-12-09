"""Users made through the API disappear once emptied; users made from the web UI stay."""

from __future__ import annotations

import pytest

from poubelmail.storage import ORIGIN_API, ORIGIN_WEB, Storage
from quality_helpers import make, to_bytes

WEB = {"X-Poubelmail-Source": "web"}


@pytest.fixture
def http(server):
    return server.web.app.test_client()


def add(storage, box="bob", **kwargs):
    return storage.add_message(
        box=box, mail_from="a@b.c", rcpt_to=f"{box}@x.org", rcpt_tos=[f"{box}@x.org"],
        raw=to_bytes(make()), **kwargs,
    )  # fmt: skip


def names(storage):
    return [u["name"] for u in storage.list_users()]


class TestStorage:
    def test_api_user_survives_until_it_has_had_messages(self):
        storage = Storage()
        storage.set_user("bob", 1000, origin=ORIGIN_API)
        assert names(storage) == ["bob"]  # never had a message: kept
        first = add(storage)
        assert names(storage) == ["bob"]
        assert storage.delete_message("bob", first)
        assert names(storage) == []

    def test_web_user_is_kept_when_emptied(self):
        storage = Storage()
        storage.set_user("bob", 1000, origin=ORIGIN_WEB)
        add(storage)
        storage.clear_box("bob")
        assert names(storage) == ["bob"]
        assert storage.list_users()[0]["origin"] == "web"

    def test_last_writer_decides(self):
        storage = Storage()
        storage.set_user("bob", 1000, origin=ORIGIN_API)
        add(storage)
        storage.set_user("bob", 1000, origin=ORIGIN_WEB)
        storage.clear_box("bob")
        assert names(storage) == ["bob"]
        add(storage)
        storage.set_user("bob", 1000, {"dns": True}, origin=ORIGIN_API)
        storage.clear_box("bob")
        assert names(storage) == []

    def test_invalid_origin(self):
        with pytest.raises(ValueError, match="origin"):
            Storage().set_user("bob", 1, origin="cli")

    def test_removed_by_retention(self):
        storage = Storage(retention_days=1)
        storage.set_user("bob", 1000)
        add(storage, received_at=1.0)  # ancient: purged right away by add_message
        assert names(storage) == []

    def test_removed_by_the_message_count_limit(self):
        storage = Storage(max_messages=1)
        storage.set_user("bob", 1000)
        add(storage, box="bob")
        add(storage, box="carl")  # pushes bob's only message out
        assert names(storage) == []

    def test_old_database_users_are_kept(self, tmp_path):
        import sqlite3

        path = str(tmp_path / "old.db")
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE users (name TEXT PRIMARY KEY, max_size INTEGER NOT NULL, "
            "created_at REAL NOT NULL)"
        )
        conn.execute("INSERT INTO users VALUES ('bob', 10, 1.0)")
        conn.commit()
        conn.close()
        storage = Storage(path)
        add(storage)
        storage.clear_box("bob")
        assert names(storage) == ["bob"]


class TestApi:
    def test_origin_from_the_header(self, http):
        assert http.post("/api/users", json={"name": "a"}).get_json()["origin"] == "api"
        assert (
            http.post("/api/users", json={"name": "w"}, headers=WEB).get_json()["origin"] == "web"
        )
        assert http.patch("/api/users/a", json={}, headers=WEB).get_json()["origin"] == "web"
        assert http.put("/api/users/a/quality", json={"dns": True}).status_code == 200
        assert http.get("/api/users/a").get_json()["origin"] == "api"
        http.put("/api/users/a/quality", json={"dns": True}, headers=WEB)
        assert http.get("/api/users/a").get_json()["origin"] == "web"

    def test_end_to_end(self, http, smtp):
        http.post("/api/users", json={"name": "apiuser"})
        http.post("/api/users", json={"name": "webuser"}, headers=WEB)
        for name in ("apiuser", "webuser"):
            smtp.sendmail("a@b.c", [f"{name}@example.com"], to_bytes(make()))
            assert http.delete(f"/api/boxes/{name}").status_code == 200
        assert [u["name"] for u in http.get("/api/users").get_json()] == ["webuser"]
        assert "apiuser" not in {b["name"] for b in http.get("/api/boxes").get_json()}
