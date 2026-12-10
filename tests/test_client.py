"""The API client library, against a live server."""

from __future__ import annotations

import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from conftest import make_message
from poubelmail_client import (
    Mailbox,
    NotFoundError,
    PoubelmailClient,
    PoubelmailError,
    WaitTimeoutError,
    pytest_plugin,
)


def send_later(smtp_factory, delay: float, **kwargs) -> threading.Thread:
    """Send a message from a background thread after ``delay`` seconds."""

    def run() -> None:
        time.sleep(delay)
        with smtp_factory() as smtp:
            smtp.send_message(make_message(**kwargs))

    thread = threading.Thread(target=run)
    thread.start()
    return thread


@pytest.fixture
def smtp_factory(server):
    import smtplib

    return lambda: smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10)


class TestReading:
    def test_boxes_and_messages(self, smtp, client):
        smtp.send_message(make_message(subject="Hello", to="alice@x.org"))
        boxes = {b.name: b for b in client.boxes()}
        assert boxes["alice"].count == 1
        assert isinstance(boxes["alice"].last_received, datetime)
        (summary,) = client.list_messages("alice")
        assert summary.subject == "Hello"
        assert summary.from_ == "sender@example.org"
        assert summary.attachment_count == 0
        assert not summary.rejected

    def test_box_names_are_normalised_like_addresses(self, smtp, client):
        smtp.send_message(make_message(to="alice@x.org"))
        assert client.list_messages("Alice@Any.Domain")

    def test_full_message(self, smtp, client):
        smtp.send_message(
            make_message(
                subject="Full",
                html="<b>rich</b>",
                attachment=("a.txt", b"hello", "text/plain"),
            )
        )
        (summary,) = client.list_messages("alice")
        message = client.get_message("alice", summary.id)
        assert message.subject == "Full"
        assert "rich" in message.html
        assert message.header("subject") == "Full"
        assert message.header("X-Missing", "dflt") == "dflt"
        assert len(message.header_all("Received")) == 1
        assert [a.filename for a in message.attachments] == ["a.txt"]
        assert client.get_attachment("alice", message.id, 0) == b"hello"
        assert client.get_raw("alice", message.id).startswith(b"Return-Path:")

    def test_get_message_by_subject(self, smtp, client):
        smtp.send_message(make_message(subject="Need: 100% / ok?", body="special"))
        message = client.get_message_by_subject("alice", "Need: 100% / ok?")
        assert message.text.strip() == "special"

    def test_missing_things_raise_not_found(self, client):
        with pytest.raises(NotFoundError) as info:
            client.get_message("alice", 12345)
        assert info.value.status == 404
        with pytest.raises(NotFoundError):
            client.get_message_by_subject("alice", "nope")

    def test_filters(self, smtp, client):
        smtp.send_message(make_message(subject="A", sender="x@one.org", body="needle"))
        smtp.send_message(make_message(subject="B", sender="y@two.org", body="hay"))
        assert [m.subject for m in client.list_messages("alice", text="needle")] == ["A"]
        assert [m.subject for m in client.list_messages("alice", sender="two.org")] == ["B"]
        past = datetime.now(timezone.utc) - timedelta(minutes=5)
        assert len(client.list_messages("alice", since=past)) == 2
        future = datetime.now(timezone.utc) + timedelta(minutes=5)
        assert client.list_messages("alice", since=future) == []
        assert client.list_messages("alice", since=datetime.now() + timedelta(days=1)) == []

    def test_delete_and_clear(self, smtp, client):
        for _ in range(3):
            smtp.send_message(make_message())
        first, *_ = client.list_messages("alice")
        client.delete_message("alice", first.id)
        assert client.clear_box("alice") == 2
        assert client.list_messages("alice") == []

    def test_health(self, client):
        assert client.health()["status"] == "ok"

    def test_unreachable_server(self):
        with pytest.raises(PoubelmailError, match="cannot reach"):
            PoubelmailClient("http://127.0.0.1:1", timeout=1).health()


class TestWaitForMessages:
    def test_returns_messages_already_there(self, smtp, client):
        smtp.send_message(make_message(subject="Ready"))
        (message,) = client.wait_for_messages("alice", subject="Ready", timeout=2)
        assert message.subject == "Ready"
        assert message.text.strip() == "Hello, world!"

    def test_waits_for_a_late_message(self, smtp_factory, client):
        thread = send_later(smtp_factory, 0.5, subject="Late")
        started = time.monotonic()
        (message,) = client.wait_for_messages("alice", subject="Late", timeout=5)
        thread.join()
        assert message.subject == "Late"
        assert time.monotonic() - started >= 0.4

    def test_times_out_with_a_helpful_error(self, client):
        started = time.monotonic()
        with pytest.raises(WaitTimeoutError, match=r"subject='Never'.*found 0") as info:
            client.wait_for_messages("alice", subject="Never", timeout=0.5, interval=0.1)
        assert isinstance(info.value, TimeoutError)
        assert time.monotonic() - started < 3

    def test_subject_is_an_exact_case_insensitive_match(self, smtp, client):
        smtp.send_message(make_message(subject="Reset your password now"))
        with pytest.raises(WaitTimeoutError):
            client.wait_for_messages("alice", subject="Reset your password", timeout=0.3)
        smtp.send_message(make_message(subject="Reset Your Password"))
        (message,) = client.wait_for_messages("alice", subject="reset your password", timeout=2)
        assert message.subject == "Reset Your Password"

    def test_subject_regex(self, smtp, client):
        smtp.send_message(make_message(subject="Your code is 123456"))
        (message,) = client.wait_for_messages("alice", subject=re.compile(r"code is \d{6}"))
        assert message.subject.endswith("123456")

    def test_count_waits_for_several_messages_oldest_first(self, smtp_factory, client):
        threads = [send_later(smtp_factory, 0.2 * i, subject=f"n{i}") for i in range(3)]
        messages = client.wait_for_messages("alice", count=3, timeout=5)
        for thread in threads:
            thread.join()
        assert sorted(m.subject for m in messages) == ["n0", "n1", "n2"]
        assert [m.id for m in messages] == sorted(m.id for m in messages)

    def test_recipient_deduces_the_box(self, smtp, client):
        smtp.send_message(make_message(to="carol@example.com"))
        (message,) = client.wait_for_messages(recipient="carol@example.com", timeout=2)
        assert message.box == "carol"

    def test_full_recipient_address_must_match(self, smtp, client):
        smtp.send_message(make_message(to="carol@one.com"))
        with pytest.raises(WaitTimeoutError):
            client.wait_for_messages(recipient="carol@other.com", timeout=0.3)
        assert client.wait_for_messages(recipient="Carol@ONE.com", timeout=2)

    def test_recipient_can_be_any_of_several(self, smtp, client):
        smtp.send_message(make_message(to=["dan@a.com", "erin@b.com"]))
        assert client.wait_for_messages("erin", recipient="dan@a.com", timeout=2)

    def test_sender_and_text_filters(self, smtp, client):
        smtp.send_message(make_message(sender="noreply@app.io", body="token abc"))
        smtp.send_message(make_message(sender="other@x.org", body="nothing"))
        (message,) = client.wait_for_messages("alice", sender="app.io", text="token", timeout=2)
        assert message.mail_from == "noreply@app.io"

    def test_since_id_ignores_older_messages(self, smtp, client):
        smtp.send_message(make_message(subject="old"))
        last = client.list_messages("alice")[0].id
        with pytest.raises(WaitTimeoutError):
            client.wait_for_messages("alice", since_id=last, timeout=0.3)
        smtp.send_message(make_message(subject="new"))
        (message,) = client.wait_for_messages("alice", since_id=last, timeout=2)
        assert message.subject == "new"

    def test_rejected_envelopes_are_ignored_unless_asked(self, server, client):
        import smtplib

        with (
            smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp,
            pytest.raises(smtplib.SMTPRecipientsRefused),
        ):
            smtp.send_message(make_message(sender="dev@app.test", to="notexist@x.org"))
        with pytest.raises(WaitTimeoutError):
            client.wait_for_messages("dev", timeout=0.3)
        (record,) = client.wait_for_messages("dev", include_rejected=True, timeout=2)
        assert record.rejected
        assert record.smtp_code == 550

    def test_argument_validation(self, client):
        with pytest.raises(ValueError, match="box or recipient"):
            client.wait_for_messages()
        with pytest.raises(ValueError, match="count"):
            client.wait_for_messages("alice", count=0)


class TestUsersAndAuths:
    def test_users(self, client):
        assert client.create_user("bob")["max_size"] == 102400
        assert client.create_user("carl", "1M")["max_size"] == 1048576
        assert {u["name"] for u in client.users()} == {"bob", "carl"}
        client.delete_user("bob")
        with pytest.raises(NotFoundError):
            client.delete_user("bob")

    def test_invalid_user_raises(self, client):
        with pytest.raises(PoubelmailError) as info:
            client.create_user("x", "garbage")
        assert info.value.status == 400

    def test_auths(self, client):
        assert client.set_auth("u", "p")["created"] is True
        assert [a["username"] for a in client.auths()] == ["u"]
        client.delete_auth("u")
        assert client.auths() == []


class TestMailbox:
    def test_mailbox_helper(self, smtp, client):
        box = client.box("Alice@x.org")
        assert isinstance(box, Mailbox)
        assert box.name == "alice"
        assert box.address("test.io") == "alice@test.io"
        smtp.send_message(make_message(subject="hi"))
        assert len(box.messages()) == 1
        (message,) = box.wait_for_messages(subject="hi", timeout=2)
        assert message.subject == "hi"
        assert box.clear() == 1


class TestPytestPlugin:
    """The public fixtures (embedded server, client and unique mailbox)."""

    def test_fixtures_work_together(self, poubelmail_server, poubelmail_client, poubelmail_box):
        assert poubelmail_client is poubelmail_server.client
        assert poubelmail_box.name.startswith("test-")
        with poubelmail_server.smtp_connect() as smtp:
            smtp.send_message(make_message(subject="fixture", to=poubelmail_box.address()))
        (message,) = poubelmail_box.wait_for_messages(subject="fixture", timeout=3)
        assert message.text.strip() == "Hello, world!"

    def test_each_test_gets_its_own_box(self, poubelmail_box, poubelmail_client):
        assert poubelmail_box.messages() == []
        assert poubelmail_box.name not in {b.name for b in poubelmail_client.boxes()}

    def test_box_is_cleared_after_the_test(self, pytester, poubelmail_server):
        pytester.makepyfile(
            """
            def test_send(poubelmail_server, poubelmail_box):
                with poubelmail_server.smtp_connect() as smtp:
                    message = "Subject: x\\r\\n\\r\\nx\\r\\n"
                    smtp.sendmail("a@b.c", [poubelmail_box.address()], message)
                poubelmail_box.wait_for_messages(timeout=3)
                open("box-name", "w").write(poubelmail_box.name)
            """
        )
        import os

        env = {
            "POUBELMAIL_URL": poubelmail_server.url,
            "POUBELMAIL_SMTP_HOST": poubelmail_server.smtp_host,
            "POUBELMAIL_SMTP_PORT": str(poubelmail_server.smtp_port),
        }
        saved = {key: os.environ.get(key) for key in env}
        os.environ.update(env)
        try:
            result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        result.assert_outcomes(passed=1)
        name = (pytester.path / "box-name").read_text()
        assert poubelmail_server.client.list_messages(name) == []


class TestConnectionErrors:
    def test_reset_while_reading_is_wrapped(self, monkeypatch):
        def reset(*args, **kwargs):
            raise ConnectionResetError(104, "Connection reset by peer")

        monkeypatch.setattr("urllib.request.urlopen", reset)
        with pytest.raises(PoubelmailError, match="cannot reach"):
            PoubelmailClient("http://127.0.0.1:1").health()


def test_the_fixture_exposes_the_failure_ports(poubelmail_server):
    assert poubelmail_server.auth_port == poubelmail_server.smtp_port + 1
    assert poubelmail_server.noconnect_port == poubelmail_server.smtp_port + 2
    assert poubelmail_server.heloerror_port == poubelmail_server.smtp_port + 3


class TestSmallBehaviours:
    def test_reprs(self, client):
        assert repr(client) == f"PoubelmailClient({client.base_url!r})"
        assert repr(client.box("Alice@x.org")) == "Mailbox('alice')"

    def test_none_parameters_are_not_sent(self, client):
        assert client._request("GET", "/api/health", params={"unused": None})

    def test_wait_ignores_messages_whose_subject_does_not_match_the_regex(self, smtp, client):
        smtp.send_message(make_message(subject="Something else"))
        with pytest.raises(WaitTimeoutError):
            client.wait_for_messages(
                "alice", subject=re.compile(r"^Welcome"), timeout=0.5, interval=0.1
            )


class TestPluginInProcess:
    """Run the plugin fixtures in this process, so that their code is measured."""

    def test_an_external_server_is_used_when_poubelmail_url_is_set(
        self, pytester, monkeypatch, server
    ):
        monkeypatch.setenv("POUBELMAIL_URL", f"http://127.0.0.1:{server.config.web_port}/")
        monkeypatch.setenv("POUBELMAIL_SMTP_PORT", str(server.config.smtp_port))
        monkeypatch.delenv("POUBELMAIL_SMTP_HOST", raising=False)
        pytester.makepyfile(
            f"""
            def test_external(poubelmail_server):
                assert poubelmail_server.url == "http://127.0.0.1:{server.config.web_port}"
                assert poubelmail_server.smtp_host == "127.0.0.1"
                assert poubelmail_server.smtp_port == {server.config.smtp_port}
                with poubelmail_server.smtp_connect() as smtp:
                    assert smtp.noop()[0] == 250
            """
        )
        pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(passed=1)

    def test_tests_are_skipped_when_the_server_is_not_installed(self, pytester, monkeypatch):
        monkeypatch.delenv("POUBELMAIL_URL", raising=False)
        monkeypatch.setitem(sys.modules, "poubelmail.cli", None)
        pytester.makepyfile("def test_it(poubelmail_server): pass")
        pytester.runpytest("-p", "no:cacheprovider").assert_outcomes(skipped=1)

    def test_free_smtp_port_gives_up_when_no_port_is_suitable(self, monkeypatch):
        monkeypatch.setattr(pytest_plugin, "_free_port", lambda: 65001)
        with pytest.raises(RuntimeError, match="four consecutive free ports"):
            pytest_plugin._free_smtp_port()
