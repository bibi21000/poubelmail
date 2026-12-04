"""Server logs: the ring buffer, ``/api/logs``, what the server logs, the client and the web UI.

The loggers are process-wide, so the integration tests look for unique markers (addresses
made for the test) instead of counting entries.
"""

from __future__ import annotations

import logging
import smtplib
import time
import uuid

import pytest

from conftest import make_message
from poubelmail.cli import CAPTURED_LOGGERS, Server
from poubelmail.config import ServerConfig
from poubelmail.logbuffer import LogBuffer
from poubelmail_client import PoubelmailClient, PoubelmailError
from poubelmail_client.pytest_plugin import _free_port, _free_smtp_port


def unique(prefix: str = "t") -> str:
    return f"{prefix}{uuid.uuid4().hex[:10]}"


@pytest.fixture
def buffer():
    handler = LogBuffer(capacity=5)
    logger = logging.getLogger(f"poubelmail.test.{unique()}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(handler)
    handler.logger = logger  # type: ignore[attr-defined]
    return handler


class TestLogBuffer:
    def test_entries_have_increasing_ids_and_the_record_data(self, buffer):
        buffer.logger.info("hello %s", "world")
        buffer.logger.warning("careful")
        first, second = buffer.entries()
        assert (first.id, second.id) == (1, 2)
        assert first.level == "info"
        assert first.message == "hello world"
        assert first.logger == buffer.logger.name
        assert second.level == "warning"
        assert first.timestamp <= second.timestamp
        assert buffer.last_id == 2

    def test_capacity_keeps_the_most_recent_entries(self, buffer):
        for i in range(8):
            buffer.logger.info("line %d", i)
        entries = buffer.entries()
        assert [e.message for e in entries] == [f"line {i}" for i in range(3, 8)]
        assert entries[-1].id == 8
        assert buffer.last_id == 8

    def test_level_filter(self, buffer):
        buffer.logger.debug("d")
        buffer.logger.info("i")
        buffer.logger.warning("w")
        buffer.logger.error("e")
        assert [e.message for e in buffer.entries(level="debug")] == ["d", "i", "w", "e"]
        assert [e.message for e in buffer.entries(level="info")] == ["i", "w", "e"]
        assert [e.message for e in buffer.entries(level="warning")] == ["w", "e"]
        assert [e.message for e in buffer.entries(level="error")] == ["e"]
        assert [e.message for e in buffer.entries(level=logging.WARNING)] == ["w", "e"]

    def test_text_filter_is_case_insensitive_and_covers_the_logger_name(self, buffer):
        buffer.logger.info("Refused RCPT")
        buffer.logger.info("something else")
        assert [e.message for e in buffer.entries(text="rcpt")] == ["Refused RCPT"]
        assert len(buffer.entries(text=buffer.logger.name.upper())) == 2
        assert buffer.entries(text="nothing like that") == []

    def test_since_id_and_limit(self, buffer):
        for i in range(4):
            buffer.logger.info("line %d", i)
        assert [e.message for e in buffer.entries(since_id=2)] == ["line 2", "line 3"]
        assert [e.message for e in buffer.entries(limit=2)] == ["line 2", "line 3"]
        assert buffer.entries(since_id=buffer.last_id) == []

    def test_clear_keeps_the_ids_increasing(self, buffer):
        buffer.logger.info("a")
        buffer.logger.info("b")
        assert buffer.clear() == 2
        assert buffer.entries() == []
        buffer.logger.info("c")
        assert buffer.entries()[0].id == 3

    def test_exceptions_are_included(self, buffer):
        try:
            raise ValueError("boom")
        except ValueError:
            buffer.logger.exception("failed")
        (entry,) = buffer.entries()
        assert entry.level == "error"
        assert "failed" in entry.message
        assert "ValueError: boom" in entry.message

    def test_a_broken_log_call_does_not_raise(self):
        handler = LogBuffer(5)
        record = logging.LogRecord("x", logging.INFO, "f.py", 1, "%d", ("not a number",), None)
        handler.handle(record)  # the format argument is wrong: the entry is kept as it is
        assert [e.message for e in handler.entries()] == ["%d"]

    def test_old_entries_are_dropped_after_the_retention_period(self, monkeypatch):
        handler = LogBuffer(capacity=50, retention_days=1)
        logger = logging.getLogger(f"poubelmail.test.{unique()}")
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(handler)
        now = time.time()
        monkeypatch.setattr(time, "time", lambda: now - 2 * 86400)
        for name in ("old1", "old2"):
            record = logger.makeRecord(logger.name, logging.INFO, "", 0, name, (), None)
            record.created = now - 2 * 86400
            handler.emit(record)
        monkeypatch.undo()
        logger.info("recent")
        assert [e.message for e in handler.entries()] == ["recent"]
        assert handler.last_id == 3  # ids keep increasing

    def test_purge_expired_on_demand_and_disabled_retention(self):
        old = logging.LogRecord("x", logging.INFO, "", 0, "old", (), None)
        old.created = time.time() - 40 * 86400
        kept = LogBuffer(capacity=10, retention_days=0)
        kept.emit(old)
        assert kept.purge_expired() == 0
        assert len(kept.entries()) == 1
        purging = LogBuffer(capacity=10, retention_days=30)
        purging._entries.append(kept.entries()[0])
        assert purging.purge_expired() == 1
        assert purging.entries() == []

    def test_capacity_must_be_positive(self):
        with pytest.raises(ValueError, match="at least one"):
            LogBuffer(0)


@pytest.fixture
def http(server):
    return server.web.app.test_client()


class TestLogsApi:
    def test_the_server_start_is_logged(self, http, server):
        data = http.get("/api/logs?level=info&q=poubelmail.").get_json()
        entry = data["entries"][0]
        assert set(entry) == {"id", "timestamp", "time", "level", "logger", "message"}
        smtp_messages = [e["message"] for e in data["entries"] if e["logger"] == "poubelmail.smtp"]
        web_messages = [e["message"] for e in data["entries"] if e["logger"] == "poubelmail.web"]
        assert f"SMTP listening on 127.0.0.1:{server.config.smtp_port}" in smtp_messages
        assert any(f"{server.config.noconnect_port}" in m for m in smtp_messages)
        assert any(f"{server.config.heloerror_port}" in m for m in smtp_messages)
        assert f"web UI and API on http://127.0.0.1:{server.config.web_port}" in " ".join(
            web_messages
        )
        assert data["capacity"] == 2000
        assert data["last_id"] >= entry["id"]

    def test_filters_and_pagination(self, http, server):
        marker = unique("marker")
        log = logging.getLogger("poubelmail.test")
        log.info("%s one", marker)
        log.warning("%s two", marker)
        log.error("%s three", marker)
        everything = http.get(f"/api/logs?q={marker}").get_json()
        assert [e["level"] for e in everything["entries"]] == ["info", "warning", "error"]
        warnings = http.get(f"/api/logs?q={marker}&level=warning").get_json()
        assert [e["level"] for e in warnings["entries"]] == ["warning", "error"]
        newest = http.get(f"/api/logs?q={marker}&limit=1").get_json()
        assert newest["entries"][0]["message"].endswith("three")
        after = http.get(
            f"/api/logs?since_id={everything['entries'][1]['id']}&q={marker}"
        ).get_json()
        assert [e["level"] for e in after["entries"]] == ["error"]

    @pytest.mark.parametrize(
        "query", ["level=loud", "limit=0", "limit=99999", "limit=abc", "since_id=abc"]
    )
    def test_bad_parameters_return_400(self, http, query):
        response = http.get(f"/api/logs?{query}")
        assert response.status_code == 400
        assert "error" in response.get_json()

    def test_clear(self, http):
        assert http.get("/api/logs").get_json()["count"] > 0
        assert http.delete("/api/logs").get_json()["deleted"] > 0
        after = http.get("/api/logs").get_json()
        assert after["count"] == 0
        assert after["last_id"] > 0  # the ids keep increasing

    def test_a_mailbox_named_logs_uses_the_unambiguous_route(self, http, server):
        server.storage.add_message(
            box="logs",
            mail_from="s@x.org",
            rcpt_to="logs@x.org",
            rcpt_tos=["logs@x.org"],
            raw=make_message(subject="in the logs box").as_bytes(),
        )
        data = http.get("/api/boxes/logs").get_json()
        assert [m["subject"] for m in data["messages"]] == ["in the logs box"]


class TestWhatIsLogged:
    @staticmethod
    def messages(client, text, level="debug"):
        return [e.message for e in client.logs(level=level, text=text)]

    def test_stored_message(self, smtp, client):
        sender = f"{unique('from')}@example.org"
        smtp.send_message(make_message(sender=sender, to="alice@example.com"))
        (line,) = [m for m in self.messages(client, sender, "info") if "stored message" in m]
        assert f"<{sender}>" in line
        assert "alice" in line

    def test_invalid_address_is_a_warning_with_the_reason(self, server, client):
        bad = f"<{unique('bad')}..x@example.org>"
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp:
            smtp.ehlo()
            smtp.mail("a@b.org")
            assert smtp.docmd("RCPT", f"TO:{bad}")[0] == 501
        (entry,) = client.logs(level="warning", text=bad[1:-1])
        assert entry.level == "warning"
        assert entry.logger == "poubelmail.smtp"
        assert "refused" in entry.message
        assert "doubled dot" in entry.message

    def test_special_user_rejection(self, smtp, client):
        rcpt = f"notexist{unique()}@example.org"
        with pytest.raises(smtplib.SMTPRecipientsRefused):
            smtp.send_message(make_message(to=rcpt))
        assert any("rejected" in m and "550" in m for m in self.messages(client, rcpt, "info"))

    def test_authentication(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        client = PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")
        user = unique("nobody")
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp:
            with pytest.raises(smtplib.SMTPAuthenticationError):
                smtp.login(user, "wrong")
            smtp.login("bob", "secret")
        assert any("authentication failed for " + user in m for m in self.messages(client, user))
        assert any("authenticated bob" in m for m in self.messages(client, "bob", "info"))

    def test_smtp_dialog_is_available_at_debug_level(self, server, client):
        helo = f"client-{unique()}.test"
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port, local_hostname=helo) as smtp:
            smtp.ehlo()
        entries = client.logs(text=helo)
        assert entries
        assert all(e.logger == "mail.log" for e in entries)
        assert any(">>" in e.message and "ehlo" in e.message.lower() for e in entries)
        replies = client.logs(level="debug", text="250-")
        assert any("<<" in e.message for e in replies)


class TestLifecycle:
    def test_the_buffer_is_attached_while_the_server_runs_only(self):
        config = ServerConfig(
            smtp_port=_free_smtp_port(), web_port=_free_port(), db_path=":memory:", log_buffer=50
        )
        server = Server(config)
        assert server.logs.capacity == 50
        loggers = [logging.getLogger(name) for name in CAPTURED_LOGGERS]
        assert all(server.logs not in logger.handlers for logger in loggers)
        server.start()
        try:
            assert all(server.logs in logger.handlers for logger in loggers)
            assert any("listening" in e.message for e in server.logs.entries())
        finally:
            server.stop()
        assert all(server.logs not in logger.handlers for logger in loggers)

    def test_a_server_that_fails_to_start_releases_the_buffer(self, server):
        busy = ServerConfig(
            smtp_port=server.config.smtp_port, web_port=_free_port(), db_path=":memory:"
        )
        failing = Server(busy)
        with pytest.raises(OSError, match=r"(?i)address|in use|bind"):
            failing.start()
        assert all(failing.logs not in logging.getLogger(n).handlers for n in CAPTURED_LOGGERS)


class TestClient:
    def test_logs_and_clear(self, server, client):
        marker = unique("client")
        logging.getLogger("poubelmail.test").warning("%s hello", marker)
        entries = client.logs(level="warning", text=marker)
        assert [e.message for e in entries] == [f"{marker} hello"]
        entry = entries[0]
        assert entry.level == "warning"
        assert entry.time.tzinfo is not None
        assert client.logs(text=marker, since_id=entry.id) == []
        assert len(client.logs(limit=1)) == 1
        assert client.clear_logs() > 0
        assert client.logs(text=marker) == []

    def test_invalid_level_raises(self, client):
        with pytest.raises(PoubelmailError) as info:
            client.logs(level="loud")
        assert info.value.status == 400


class TestWebUi:
    def test_the_page_has_the_logs_viewer(self, http):
        response = http.get("/")
        html = response.get_data(as_text=True)
        response.close()
        for hook in (
            'id="logs-btn"',
            'id="logs-dialog"',
            'id="logs-level"',
            'id="logs-q"',
            'id="logs-live"',
            'id="logs-clear"',
            "/api/logs",
        ):
            assert hook in html
