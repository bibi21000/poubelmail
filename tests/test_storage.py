"""Storage: retention, filters, users, credentials, and the parsing helpers."""

from __future__ import annotations

import time

import pytest

from conftest import make_message
from poubelmail.config import parse_size
from poubelmail.mailparse import box_name, parse_message, strip_html
from poubelmail.storage import Storage

DAY = 86400


def add(storage: Storage, box="alice", subject="Hi", sender="s@x.org", body="body", **kwargs):
    raw = make_message(subject=subject, sender=sender, to=f"{box}@x.org", body=body).as_bytes()
    return storage.add_message(
        box=box,
        mail_from=sender,
        rcpt_to=f"{box}@x.org",
        rcpt_tos=[f"{box}@x.org"],
        raw=raw,
        **kwargs,
    )


@pytest.fixture
def storage() -> Storage:
    return Storage(":memory:", retention_days=30, max_messages=200)


class TestRetention:
    def test_old_messages_are_purged(self, storage):
        add(storage, subject="old", received_at=time.time() - 31 * DAY)
        add(storage, subject="recent", received_at=time.time() - 29 * DAY)
        assert [m.subject for m in storage.list_messages("alice")] == ["recent"]

    def test_retention_is_configurable_and_can_be_disabled(self):
        short = Storage(":memory:", retention_days=1)
        add(short, subject="old", received_at=time.time() - 2 * DAY)
        assert short.list_messages("alice") == []
        forever = Storage(":memory:", retention_days=0)
        add(forever, subject="old", received_at=time.time() - 3650 * DAY)
        assert len(forever.list_messages("alice")) == 1

    def test_default_retention_is_30_days_and_200_messages(self):
        from poubelmail.config import DEFAULT_MAX_MESSAGES, DEFAULT_RETENTION_DAYS

        assert DEFAULT_RETENTION_DAYS == 30
        assert DEFAULT_MAX_MESSAGES == 200

    def test_oldest_messages_are_dropped_above_the_maximum(self):
        storage = Storage(":memory:", max_messages=5)
        for i in range(8):
            add(storage, box=f"box{i % 2}", subject=f"m{i}")
        assert storage.count() == 5
        subjects = {m.subject for box in ("box0", "box1") for m in storage.list_messages(box)}
        assert subjects == {"m3", "m4", "m5", "m6", "m7"}

    def test_zero_means_unlimited(self):
        storage = Storage(":memory:", max_messages=0)
        for i in range(250):
            add(storage, subject=f"m{i}")
        assert storage.count() == 250

    def test_expired_messages_are_not_listed_even_without_a_new_insert(self, storage):
        add(storage, received_at=time.time() - 40 * DAY)
        assert storage.list_boxes() == []


class TestMessages:
    def test_filters(self, storage):
        add(storage, subject="Invoice 42", sender="billing@shop.com", body="Total: 10 EUR")
        add(storage, subject="Welcome", sender="noreply@app.io", body="Hello Alice")
        assert [m.subject for m in storage.list_messages("alice", text="invoice")] == ["Invoice 42"]
        assert [m.subject for m in storage.list_messages("alice", text="HELLO alice")] == [
            "Welcome"
        ]
        assert [m.subject for m in storage.list_messages("alice", sender="shop.com")] == [
            "Invoice 42"
        ]
        assert [m.subject for m in storage.list_messages("alice", subject="welc")] == ["Welcome"]
        assert storage.list_messages("alice", text="nothing like that") == []
        assert storage.list_messages("bob") == []

    def test_text_search_covers_html_only_bodies(self, storage):
        raw = (
            b"Subject: html\r\nContent-Type: text/html\r\n\r\n"
            b"<html><style>p{}</style><body><p>Find&nbsp;me</p></body></html>"
        )
        storage.add_message(box="a", mail_from="x@y", rcpt_to="a@y", rcpt_tos=["a@y"], raw=raw)
        assert storage.list_messages("a", text="find me")
        assert not storage.list_messages("a", text="p{}")

    def test_since_and_since_id(self, storage):
        now = time.time()
        first = add(storage, subject="first", received_at=now - 100)
        add(storage, subject="second", received_at=now - 10)
        assert [m.subject for m in storage.list_messages("alice", since=now - 50)] == ["second"]
        assert [m.subject for m in storage.list_messages("alice", since_id=first)] == ["second"]

    def test_order_and_limit(self, storage):
        for i in range(5):
            add(storage, subject=f"m{i}")
        assert [m.subject for m in storage.list_messages("alice", limit=2)] == ["m4", "m3"]
        ordered = storage.list_messages("alice", newest_first=False, limit=2)
        assert [m.subject for m in ordered] == ["m0", "m1"]

    def test_find_by_subject_is_exact_and_case_insensitive(self, storage):
        add(storage, subject="Reset your password")
        add(storage, subject="Reset your password now")
        assert len(storage.find_by_subject("alice", "reset YOUR password")) == 1
        assert storage.find_by_subject("alice", "Reset") == []

    def test_get_delete_and_clear(self, storage):
        message_id = add(storage, subject="x")
        add(storage, subject="y")
        assert storage.get_message("alice", message_id).subject == "x"
        assert storage.get_message("bob", message_id) is None
        assert storage.delete_message("alice", message_id)
        assert not storage.delete_message("alice", message_id)
        assert storage.clear_box("alice") == 1

    def test_boxes_include_users_without_messages(self, storage):
        add(storage, box="alice")
        storage.set_user("bob", 2048)
        boxes = {b.name: b for b in storage.list_boxes()}
        assert boxes["alice"].count == 1
        assert boxes["bob"].count == 0
        assert boxes["bob"].max_size == 2048

    def test_database_persists_on_disk(self, tmp_path):
        path = str(tmp_path / "sub" / "p.db")
        first = Storage(path)
        add(first, subject="persisted")
        first.close()
        assert Storage(path).list_messages("alice")[0].subject == "persisted"


class TestUsersAndAuths:
    def test_user_lifecycle(self, storage):
        assert storage.set_user("bob", 1000) is True
        assert storage.set_user("bob", 2000) is False
        assert storage.get_user_max_size("bob") == 2000
        assert storage.get_user_max_size("nobody") is None
        assert storage.delete_user("bob")
        assert not storage.delete_user("bob")

    def test_auth_lifecycle(self, storage):
        assert storage.set_auth("bob", "pw") is True
        assert storage.check_auth("bob", "pw")
        assert not storage.check_auth("bob", "other")
        assert not storage.check_auth("nobody", "pw")
        assert storage.set_auth("bob", "new") is False
        assert storage.check_auth("bob", "new")
        assert "password" not in storage.list_auths()[0]
        assert storage.delete_auth("bob")


class TestHelpers:
    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            ("Alice@Example.COM", "alice"),
            ("<bob@x.org>", "bob"),
            ("postmaster", "postmaster"),
            ("first.last+tag@x.org", "first.last+tag"),
            ("<>", "mailer-daemon"),
            ('"quoted"@x.org', "quoted"),
        ],
    )
    def test_box_name(self, address, expected):
        assert box_name(address) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [("100k", 102400), ("1M", 1048576), ("1.5k", 1536), ("2048", 2048), (4096, 4096),
         ("2 KiB", 2048), ("1g", 1024**3)],
    )  # fmt: skip
    def test_parse_size(self, text, expected):
        assert parse_size(text) == expected

    @pytest.mark.parametrize("bad", ["abc", "-1", "0", "10x", "", True])
    def test_parse_size_rejects_invalid_values(self, bad):
        with pytest.raises(ValueError, match="size"):
            parse_size(bad)

    def test_strip_html(self):
        assert strip_html("<p>Hello&amp;<b>you</b></p><script>x()</script>") == "Hello& you"

    def test_parse_message_survives_garbage(self):
        parsed = parse_message(b"\xff\xfe not a mail at all")
        assert parsed.subject == ""
        assert parse_message(b"").headers == []

    def test_parse_message_with_encoded_headers_and_alternatives(self):
        msg = make_message(subject="Café", html="<p>hi</p>", body="plain")
        parsed = parse_message(msg.as_bytes())
        assert parsed.subject == "Café"
        assert parsed.text.strip() == "plain"
        assert "<p>hi</p>" in parsed.html
