"""The ``reply`` option of the mailboxes: a PDF of each received message goes back to its sender."""

from __future__ import annotations

import email
import queue
import smtplib
import sqlite3
import threading
from email import policy
from types import SimpleNamespace

import pytest
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword
from click.testing import CliRunner

from conftest import make_message
from poubelmail import pdfexport, reply
from poubelmail.cli import cli
from poubelmail.config import ServerConfig
from poubelmail.mailparse import ParsedMessage, parse_message
from poubelmail.reply import ReplyError, ReplyService, parse_relay, skip_reason, unavailable_reason
from poubelmail.storage import Storage, StoredMessage
from poubelmail_client import PoubelmailClient, PoubelmailError
from poubelmail_client.pytest_plugin import _free_port

pytestmark = pytest.mark.skipif(not pdfexport.available(), reason="reportlab is not installed")


# --------------------------------------------------------------------------- a relay to test with


class Sink:
    """A minimal SMTP server that records what it receives."""

    def __init__(self, *, reject: str | None = None, credentials: tuple[str, str] | None = None):
        self.messages: list[tuple[str, list[str], bytes]] = []
        self.reject = reject
        self.credentials = credentials
        self.logins: list[tuple[str, str]] = []
        self.port = _free_port()
        kwargs = {}
        if credentials:
            kwargs = {"authenticator": self._authenticate, "auth_required": True}
        self.controller = Controller(
            self,
            hostname="127.0.0.1",
            port=self.port,
            auth_require_tls=False,
            ready_timeout=10,
            **kwargs,
        )

    def _authenticate(self, server, session, envelope, mechanism, auth_data):
        assert isinstance(auth_data, LoginPassword)
        login = (auth_data.login.decode(), auth_data.password.decode())
        self.logins.append(login)
        return AuthResult(success=login == self.credentials, handled=False)

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if self.reject:
            return self.reject
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        self.messages.append((envelope.mail_from, list(envelope.rcpt_tos), envelope.content))
        return "250 OK"

    def parsed(self, index: int = 0):
        return email.message_from_bytes(self.messages[index][2], policy=policy.default)


@pytest.fixture
def sink():
    relay = Sink()
    relay.controller.start()
    yield relay
    relay.controller.stop(no_assert=True)


@pytest.fixture
def reply_server(make_server, sink):
    return make_server(
        reply_relay=f"127.0.0.1:{sink.port}",
        reply_security="none",
        reply_from="reply@poubelmail.test",
    )


def send(server, sender="dev@app.test", to="alice@example.com", **kwargs):
    message = make_message(sender=sender, to=to, **kwargs)
    with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10) as connection:
        connection.send_message(message, from_addr=sender or None)
    return server.replies


def send_raw(server, mail_from: str, raw: bytes, to="alice@example.com"):
    with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10) as connection:
        connection.sendmail(mail_from, [to], raw)
    return server.replies


def client_of(server) -> PoubelmailClient:
    return PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")


# --------------------------------------------------------------------------- helpers


class TestRelayParsing:
    @pytest.mark.parametrize(
        ("value", "security", "expected"),
        [
            ("smtp.example.com", "starttls", ("smtp.example.com", 587)),
            ("smtp.example.com", "ssl", ("smtp.example.com", 465)),
            ("smtp.example.com", "none", ("smtp.example.com", 25)),
            ("smtp.example.com:2525", "none", ("smtp.example.com", 2525)),
            ("smtp.example.com:", "none", ("smtp.example.com", 25)),
            ("[::1]:2525", "none", ("::1", 2525)),
            ("[::1]", "ssl", ("::1", 465)),
            ("::1", "starttls", ("::1", 587)),
            ("  host  ", "starttls", ("host", 587)),
        ],
    )
    def test_valid(self, value, security, expected):
        assert parse_relay(value, security) == expected

    @pytest.mark.parametrize(
        "value", ["", "  ", ":25", "host:abc", "host:0", "host:70000", "[::1", "[::1]x"]
    )
    def test_invalid(self, value):
        with pytest.raises(ValueError, match="relay"):
            parse_relay(value)


class TestAvailability:
    def test_ready_with_a_relay(self):
        assert unavailable_reason(ServerConfig(reply_relay="localhost:25")) is None

    def test_needs_reportlab(self, monkeypatch):
        monkeypatch.setattr(pdfexport, "_HAS_REPORTLAB", False)
        assert "reportlab" in unavailable_reason(ServerConfig(reply_relay="localhost:25"))

    def test_without_relay_it_needs_dnspython(self, monkeypatch):
        monkeypatch.setitem(__import__("sys").modules, "dns.resolver", None)
        assert "dnspython" in unavailable_reason(ServerConfig())

    def test_without_relay_dnspython_is_enough(self):
        pytest.importorskip("dns.resolver")
        assert unavailable_reason(ServerConfig()) is None

    def test_invalid_settings_fail_early(self):
        storage = Storage()
        with pytest.raises(ValueError, match="security"):
            ReplyService(storage, ServerConfig(reply_security="tls"))
        with pytest.raises(ValueError, match="relay"):
            ReplyService(storage, ServerConfig(reply_relay="host:xyz"))

    def test_default_sender_address(self):
        service = ReplyService(Storage(), ServerConfig(), hostname="mail.test")
        assert service.from_address == "poubelmail@mail.test"
        service = ServerConfig(reply_from="me@x.org")
        assert ReplyService(Storage(), service, hostname="h").from_address == "me@x.org"


def stored(mail_from="dev@app.test", kind="message") -> StoredMessage:
    return StoredMessage(
        id=1,
        box="alice",
        received_at=1796731800.0,
        kind=kind,
        mail_from=mail_from,
        rcpt_to="alice@example.com",
    )


def parsed_with(*headers: tuple[str, str]) -> ParsedMessage:
    return ParsedMessage(headers=list(headers))


class TestSkipReason:
    OWN = "poubelmail@host.test"

    def test_a_normal_message_is_answered(self):
        assert skip_reason(stored(), ParsedMessage(), self.OWN) is None
        assert skip_reason(stored('"Dev" <dev@app.test>'), ParsedMessage(), self.OWN) is None

    @pytest.mark.parametrize(
        ("message", "text"),
        [
            (stored(kind="rejected"), "not a delivered"),
            (stored(""), "null sender"),
            (stored("nobody"), "invalid sender"),
            (stored("a b@x.org"), "invalid sender"),
            (stored("MAILER-DAEMON@x.org"), "system sender"),
            (stored("postmaster@x.org"), "system sender"),
            (stored("Poubelmail@HOST.test"), "reply address itself"),
        ],
    )
    def test_skipped(self, message, text):
        assert text in skip_reason(message, ParsedMessage(), self.OWN)

    @pytest.mark.parametrize("value", ["auto-replied", "auto-generated", "Auto-Notified"])
    def test_automatic_messages_are_not_answered(self, value):
        parsed = parsed_with(("Auto-Submitted", value))
        assert "automatic message" in skip_reason(stored(), parsed, self.OWN)

    @pytest.mark.parametrize("value", ["auto-generated", "Auto-Notified"])
    def test_ignore_auto_submitted_answers_automatic_messages(self, value):
        parsed = parsed_with(("Auto-Submitted", value))
        assert skip_reason(stored(), parsed, self.OWN, ignore_auto_submitted=True) is None

    def test_ignore_auto_submitted_never_answers_replies(self):
        parsed = parsed_with(("Auto-Submitted", "auto-replied"))
        reason = skip_reason(stored(), parsed, self.OWN, ignore_auto_submitted=True)
        assert "automatic message" in reason

    def test_auto_submitted_no_is_a_human_message(self):
        parsed = parsed_with(("Auto-Submitted", " No "))
        assert skip_reason(stored(), parsed, self.OWN) is None


# --------------------------------------------------------------------------- end to end


class TestEndToEnd:
    def test_the_sender_gets_the_pdf(self, reply_server, sink):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        send(reply_server, subject="Welcome home", html="<p>Hi</p>")
        assert reply_server.replies.wait_idle()
        assert len(sink.messages) == 1
        envelope_from, recipients, _ = sink.messages[0]
        assert envelope_from == "reply@poubelmail.test"
        assert recipients == ["dev@app.test"]
        message = sink.parsed()
        assert message["To"] == "dev@app.test"
        assert message["From"] == "reply@poubelmail.test"
        assert message["Subject"] == "Re: Welcome home"
        assert message["Auto-Submitted"] == "auto-replied"
        assert message["X-Auto-Response-Suppress"] == "All"
        assert message["X-Poubelmail-Reply"] == "alice/1"
        body = message.get_body(preferencelist=("plain",)).get_content()
        assert "Welcome home" in body
        assert "Quality:" in body
        (attachment,) = list(message.iter_attachments())
        assert attachment.get_content_type() == "application/pdf"
        assert attachment.get_filename() == "alice-1-Welcome-home.pdf"
        assert attachment.get_content().startswith(b"%PDF")
        (record,) = client.replies()
        assert record["status"] == "sent"
        assert record["to"] == "dev@app.test"
        assert record["box"] == "alice"

    def test_the_reply_links_to_the_original(self, reply_server, sink):
        client_of(reply_server).create_user("alice", reply=True)
        raw = make_message()
        raw["Message-ID"] = "<original-1@app.test>"
        send_raw(reply_server, "dev@app.test", raw.as_bytes())
        reply_server.replies.wait_idle()
        original_id = "<original-1@app.test>"
        message = sink.parsed()
        assert message["In-Reply-To"] == original_id
        assert message["References"] == original_id

    def test_a_subject_that_is_already_a_reply_is_kept(self, reply_server, sink):
        client_of(reply_server).create_user("alice", reply=True)
        send(reply_server, subject="Re: hello")
        reply_server.replies.wait_idle()
        assert sink.parsed()["Subject"] == "Re: hello"

    def test_the_pdf_follows_the_quality_settings_of_the_mailbox(self, reply_server, sink):
        client_of(reply_server).create_user(
            "alice", reply=True, quality={"providers": ["gmail"], "disabled_checks": ["dns.*"]}
        )
        send(reply_server)
        reply_server.replies.wait_idle()
        (attachment,) = list(sink.parsed().iter_attachments())
        assert attachment.get_content().startswith(b"%PDF")

    def test_dns_checks_of_the_mailbox_use_one_shared_resolver(
        self, reply_server, sink, monkeypatch
    ):
        created = []

        class FakeResolver:
            def __init__(self):
                created.append(self)

            def txt(self, name):
                return []

            def mx(self, name):
                return []

            def addresses(self, name):
                return []

            def ptr(self, ip):
                return []

        monkeypatch.setattr(reply, "DnsPythonResolver", FakeResolver)
        client_of(reply_server).create_user("alice", reply=True, quality={"dns": True})
        send(reply_server)
        send(reply_server)
        reply_server.replies.wait_idle()
        assert len(sink.messages) == 2
        assert len(created) == 1

    def test_mailboxes_without_the_option_do_not_reply(self, reply_server, sink):
        client_of(reply_server).create_user("alice")
        send(reply_server)
        send(reply_server, to="bob@example.com")
        reply_server.replies.wait_idle()
        assert sink.messages == []
        assert client_of(reply_server).replies() == []

    def test_switching_the_option_off(self, reply_server, sink):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        client.update_user("alice", reply=False)
        send(reply_server)
        reply_server.replies.wait_idle()
        assert sink.messages == []
        assert client.user("alice")["reply"] is False

    def test_one_reply_per_receiving_mailbox(self, reply_server, sink):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        client.create_user("bob", reply=True)
        with smtplib.SMTP("127.0.0.1", reply_server.config.smtp_port, timeout=10) as connection:
            connection.send_message(
                make_message(to=["alice@example.com", "bob@example.com", "carol@example.com"]),
                from_addr="dev@app.test",
            )
        reply_server.replies.wait_idle()
        assert sorted(m["X-Poubelmail-Reply"] for m in map(self._parse, sink.messages)) == [
            "alice/1",
            "bob/2",
        ]

    @staticmethod
    def _parse(entry):
        return email.message_from_bytes(entry[2], policy=policy.default)

    def test_the_reply_goes_to_the_envelope_sender(self, reply_server, sink):
        client_of(reply_server).create_user("alice", reply=True)
        message = make_message(sender="header@elsewhere.test")
        send_raw(reply_server, "bounce@app.test", message.as_bytes())
        reply_server.replies.wait_idle()
        assert sink.messages[0][1] == ["bounce@app.test"]


class TestNoLoops:
    def test_null_sender(self, reply_server, sink):
        client_of(reply_server).create_user("alice", reply=True)
        send_raw(reply_server, "", make_message().as_bytes())
        reply_server.replies.wait_idle()
        assert sink.messages == []
        (record,) = client_of(reply_server).replies()
        assert record["status"] == "skipped"
        assert "null sender" in record["detail"]

    def test_automatic_message(self, reply_server, sink):
        client_of(reply_server).create_user("alice", reply=True)
        message = make_message()
        message["Auto-Submitted"] = "auto-generated"
        send_raw(reply_server, "dev@app.test", message.as_bytes())
        reply_server.replies.wait_idle()
        assert sink.messages == []
        assert client_of(reply_server).replies()[0]["status"] == "skipped"

    def test_automatic_message_answered_with_the_option(self, make_server, sink):
        server = make_server(
            reply_relay=f"127.0.0.1:{sink.port}",
            reply_security="none",
            reply_from="reply@poubelmail.test",
            reply_ignore_auto_submitted=True,
        )
        client_of(server).create_user("alice", reply=True)
        message = make_message()
        message["Auto-Submitted"] = "auto-generated"
        send_raw(server, "dev@app.test", message.as_bytes())
        server.replies.wait_idle()
        assert len(sink.messages) == 1
        assert client_of(server).replies()[0]["status"] == "sent"

    def test_replies_are_still_skipped_with_the_option(self, make_server, sink):
        server = make_server(
            reply_relay=f"127.0.0.1:{sink.port}",
            reply_security="none",
            reply_from="reply@poubelmail.test",
            reply_ignore_auto_submitted=True,
        )
        client_of(server).create_user("alice", reply=True)
        message = make_message()
        message["Auto-Submitted"] = "auto-replied"
        send_raw(server, "dev@app.test", message.as_bytes())
        server.replies.wait_idle()
        assert sink.messages == []
        assert client_of(server).replies()[0]["status"] == "skipped"

    def test_two_servers_answering_each_other_stop_after_one_reply(self, make_server):
        # The relay is poubelmail itself: its own reply comes back to a mailbox with the option.
        server = make_server(max_size=5 * 1024 * 1024, reply_security="none")
        server.config.reply_relay = f"127.0.0.1:{server.config.smtp_port}"
        client = client_of(server)
        client.create_user("alice", reply=True)
        client.create_user("dev", reply=True)
        send(server, sender="dev@app.test", to="alice@example.com")
        for _ in range(3):  # the reply, then the (skipped) answer to the reply
            server.replies.wait_idle()
        records = client.replies()
        assert sorted(r["status"] for r in records) == ["sent", "skipped"]
        skipped = next(r for r in records if r["status"] == "skipped")
        assert "reply address itself" in skipped["detail"] or "Auto-Submitted" in skipped["detail"]
        assert client.list_messages("dev")[0].subject.startswith("Re:")
        assert len(client.list_messages("alice")) == 1

    def test_rate_limit_per_sender(self, reply_server, sink, monkeypatch):
        monkeypatch.setattr(reply, "RATE_LIMIT", (2, 3600.0))
        client_of(reply_server).create_user("alice", reply=True)
        for _ in range(3):
            send(reply_server)
        reply_server.replies.wait_idle()
        statuses = [r["status"] for r in client_of(reply_server).replies()]
        assert sorted(statuses) == ["sent", "sent", "skipped"]
        send(reply_server, sender="other@app.test")
        reply_server.replies.wait_idle()
        assert len(sink.messages) == 3

    def test_the_window_of_the_rate_limit_slides(self, monkeypatch):
        monkeypatch.setattr(reply, "RATE_LIMIT", (1, 0.0))
        service = ReplyService(Storage(), ServerConfig(), hostname="h")
        assert service._rate_limited("a@x.org") is False
        assert service._rate_limited("A@x.org") is False  # the first one is already outdated


class TestFailures:
    def test_relay_down(self, make_server):
        server = make_server(reply_relay=f"127.0.0.1:{_free_port()}", reply_security="none")
        client = client_of(server)
        client.create_user("alice", reply=True)
        send(server)
        server.replies.wait_idle()
        (record,) = client.replies()
        assert record["status"] == "failed"
        assert record["detail"]
        # the worker is still alive and the message was stored anyway
        send(server)
        server.replies.wait_idle()
        assert len(client.replies()) == 2
        assert len(client.list_messages("alice")) == 2

    def test_relay_refuses_the_recipient(self, make_server):
        refusing = Sink(reject="550 no such user")
        refusing.controller.start()
        try:
            server = make_server(reply_relay=f"127.0.0.1:{refusing.port}", reply_security="none")
            client = client_of(server)
            client.create_user("alice", reply=True)
            send(server)
            server.replies.wait_idle()
            (record,) = client.replies()
            assert record["status"] == "failed"
            assert "550" in record["detail"]
        finally:
            refusing.controller.stop(no_assert=True)

    def test_message_deleted_before_the_reply(self, reply_server):
        service = reply_server.replies
        assert service.reply_to("alice", 123) is False
        assert service.history[-1].status == "skipped"

    def test_unexpected_errors_do_not_kill_the_worker(self, reply_server, sink, monkeypatch):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        service = reply_server.replies
        original = service.reply_to
        calls = []

        def flaky(box, message_id):
            calls.append(message_id)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return original(box, message_id)

        monkeypatch.setattr(service, "reply_to", flaky)
        send(reply_server)
        send(reply_server)
        service.wait_idle()
        assert len(sink.messages) == 1

    def test_queue_full(self, monkeypatch):
        service = ReplyService(Storage(), ServerConfig(reply_relay="x:25"), hostname="h")
        service._queue = queue.Queue(1)
        service._thread = threading.current_thread()  # "alive": no worker is started
        service.submit("alice", 1)
        service.submit("alice", 2)
        assert service.history[-1].status == "failed"
        assert "queue is full" in service.history[-1].detail

    def test_wait_idle_times_out(self):
        service = ReplyService(Storage(), ServerConfig(reply_relay="x:25"), hostname="h")
        service._queue.put(("alice", 1))
        assert service.wait_idle(0.05) is False

    def test_stop_without_a_worker_and_restart(self, reply_server, sink):
        service = reply_server.replies
        service.stop()  # nothing running yet
        client_of(reply_server).create_user("alice", reply=True)
        send(reply_server)
        service.wait_idle()
        service.stop()
        send(reply_server)  # a new worker is started
        service.wait_idle()
        assert len(sink.messages) == 2


class TestRelayOptions:
    def test_login_to_the_relay(self, make_server):
        relay = Sink(credentials=("bot", "secret"))
        relay.controller.start()
        try:
            server = make_server(
                reply_relay=f"127.0.0.1:{relay.port}",
                reply_security="none",
                reply_user="bot",
                reply_password="secret",
            )
            client_of(server).create_user("alice", reply=True)
            send(server)
            server.replies.wait_idle()
            assert relay.logins == [("bot", "secret")]
            assert len(relay.messages) == 1
        finally:
            relay.controller.stop(no_assert=True)

    def test_wrong_password(self, make_server):
        relay = Sink(credentials=("bot", "secret"))
        relay.controller.start()
        try:
            server = make_server(
                reply_relay=f"127.0.0.1:{relay.port}",
                reply_security="none",
                reply_user="bot",
                reply_password="nope",
            )
            client = client_of(server)
            client.create_user("alice", reply=True)
            send(server)
            server.replies.wait_idle()
            assert client.replies()[0]["status"] == "failed"
        finally:
            relay.controller.stop(no_assert=True)

    @pytest.mark.parametrize(("security", "implicit"), [("ssl", True), ("starttls", False)])
    def test_encryption_modes(self, monkeypatch, security, implicit):
        events = []

        class FakeSMTP:
            def __init__(self, host, port, timeout=None, context=None):
                events.append(("connect", type(self).__name__, host, port, context is not None))

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def ehlo(self, name=None):
                events.append(("ehlo", name))

            def has_extn(self, name):
                return True

            def starttls(self, context=None):
                events.append(("starttls", context.check_hostname))

            def login(self, user, password):
                events.append(("login", user, password))

            def send_message(self, message, from_addr=None, to_addrs=None):
                events.append(("send", from_addr, to_addrs))
                return {}

        class FakeSSL(FakeSMTP):
            pass

        monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
        monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSSL)
        config = ServerConfig(
            reply_relay="mail.test",
            reply_security=security,
            reply_user="u",
            reply_password="p",
            reply_from="Poubelmail <p@m.test>",
        )
        service = ReplyService(Storage(), config, hostname="h.test")
        message = parse_message(b"")  # any object: the fake never reads the message
        service.deliver(SimpleNamespaceMessage("dev@app.test") if message else None)
        kinds = [e[0] for e in events]
        assert events[0][1] == ("FakeSSL" if implicit else "FakeSMTP")
        assert events[0][3] == (465 if implicit else 587)
        assert ("starttls" in kinds) is (not implicit)
        assert ("login", "u", "p") in events
        assert ("send", "p@m.test", ["dev@app.test"]) in events
        if not implicit:
            assert ("starttls", True) in events  # a relay is verified


class SimpleNamespaceMessage(dict):
    """Just enough of an EmailMessage for ``deliver``: ``message["To"]``."""

    def __init__(self, to):
        super().__init__(To=to)


# --------------------------------------------------------------------------- MX delivery


class TestDirectDelivery:
    @pytest.fixture
    def mx_server(self, make_server, sink, monkeypatch):
        server = make_server(reply_from="reply@poubelmail.test")  # no relay
        monkeypatch.setattr(server.replies, "mx_port", sink.port)
        client_of(server).create_user("alice", reply=True)
        return server

    def test_goes_to_the_first_mx_that_answers(self, mx_server, sink, monkeypatch):
        closed = _free_port()
        monkeypatch.setattr(
            ReplyService, "_mx_hosts", staticmethod(lambda domain: ["127.0.0.2", "127.0.0.1"])
        )
        # 127.0.0.2 does not listen on the sink's port: the next MX is tried
        send(mx_server)
        mx_server.replies.wait_idle()
        assert closed
        assert len(sink.messages) == 1
        assert sink.messages[0][1] == ["dev@app.test"]

    def test_no_mx_answers(self, mx_server, monkeypatch):
        monkeypatch.setattr(mx_server.replies, "mx_port", _free_port())
        monkeypatch.setattr(ReplyService, "_mx_hosts", staticmethod(lambda domain: ["127.0.0.1"]))
        send(mx_server)
        mx_server.replies.wait_idle()
        record = client_of(mx_server).replies()[0]
        assert record["status"] == "failed"
        assert "no MX of app.test accepted" in record["detail"]

    def test_lookup_of_the_mx_records(self, monkeypatch):
        dns_resolver = pytest.importorskip("dns.resolver")
        import dns.exception

        def record(preference, name):
            return SimpleNamespace(preference=preference, exchange=f"{name}.")

        def resolver(answers):
            def resolve(domain, rdtype, lifetime=None):
                if isinstance(answers, Exception):
                    raise answers
                return answers

            return resolve

        look = ReplyService._mx_hosts
        monkeypatch.setattr(
            dns_resolver, "resolve", resolver([record(20, "b.mx"), record(10, "a.mx")])
        )
        assert look("x.org") == ["a.mx", "b.mx"]
        monkeypatch.setattr(dns_resolver, "resolve", resolver(dns_resolver.NoAnswer()))
        assert look("x.org") == ["x.org"]
        monkeypatch.setattr(dns_resolver, "resolve", resolver(dns.exception.Timeout()))
        with pytest.raises(ReplyError, match="cannot find the MX"):
            look("x.org")
        monkeypatch.setattr(dns_resolver, "resolve", resolver([record(0, "")]))
        with pytest.raises(ReplyError, match="null MX"):
            look("x.org")


# --------------------------------------------------------------------------- API and storage


class TestApi:
    @pytest.fixture
    def http(self, reply_server):
        return reply_server.web.app.test_client()

    def test_user_option(self, http):
        created = http.post("/api/users", json={"name": "alice", "reply": True}).get_json()
        assert created["reply"] is True
        assert http.get("/api/users/alice").get_json()["reply"] is True
        assert http.get("/api/users").get_json()[0]["reply"] is True

    def test_default_is_off(self, http):
        assert http.post("/api/users", json={"name": "alice"}).get_json()["reply"] is False

    def test_put_and_patch_keep_what_is_not_given(self, http):
        http.post("/api/users", json={"name": "alice", "reply": True})
        assert http.put("/api/users/alice", json={"max_size": "10k"}).get_json()["reply"] is True
        patched = http.patch("/api/users/alice", json={"quality": {"mail_type": "bulk"}})
        assert patched.get_json()["reply"] is True
        assert http.patch("/api/users/alice", json={"reply": False}).get_json()["reply"] is False
        assert http.put("/api/users/alice/quality", json={}).status_code == 200
        assert http.get("/api/users/alice").get_json()["reply"] is False

    @pytest.mark.parametrize(
        ("value", "expected"),
        [("true", True), ("1", True), ("on", True), ("no", False), ("", False), (None, False)],
    )
    def test_accepted_values(self, http, value, expected):
        response = http.post("/api/users", json={"name": "alice", "reply": value})
        assert response.get_json()["reply"] is expected

    @pytest.mark.parametrize("value", ["maybe", 3, [True]])
    def test_invalid_values(self, http, value):
        response = http.post("/api/users", json={"name": "alice", "reply": value})
        assert response.status_code == 400
        assert "reply" in response.get_json()["error"]

    def test_refused_when_replies_cannot_work(self, http, monkeypatch):
        monkeypatch.setattr(pdfexport, "_HAS_REPORTLAB", False)
        response = http.post("/api/users", json={"name": "alice", "reply": True})
        assert response.status_code == 400
        assert "poubelmail[pdf]" in response.get_json()["error"]
        assert http.post("/api/users", json={"name": "bob", "reply": False}).status_code == 201
        assert http.get("/health").get_json()["reply_available"] is False

    def test_health_says_replies_are_available(self, http):
        assert http.get("/health").get_json()["reply_available"] is True

    def test_history_filtered_by_box(self, reply_server, http):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        client.create_user("bob", reply=True)
        send(reply_server, to="alice@example.com")
        send(reply_server, to="bob@example.com")
        reply_server.replies.wait_idle()
        assert [r["box"] for r in client.replies()] == ["bob", "alice"]  # newest first
        assert [r["box"] for r in client.replies("alice")] == ["alice"]

    def test_the_client_reports_errors(self, reply_server):
        with pytest.raises(PoubelmailError):
            client_of(reply_server).create_user("alice", reply="maybe")  # type: ignore[arg-type]

    def test_api_made_users_are_still_removed_when_empty(self, reply_server):
        client = client_of(reply_server)
        client.create_user("alice", reply=True)
        send(reply_server)
        reply_server.replies.wait_idle()
        client.clear_box("alice")
        assert client.users() == []


class TestStorage:
    def test_reply_is_stored_and_kept_by_set_user(self):
        storage = Storage()
        storage.set_user("alice", 1000, reply=True)
        assert storage.get_user_reply("alice") is True
        storage.set_user("alice", 2000)  # None: unchanged
        assert storage.get_user_reply("alice") is True
        storage.set_user("alice", 2000, {"mail_type": "bulk"})
        assert storage.get_user_reply("alice") is True
        storage.set_user("alice", 2000, reply=False)
        assert storage.get_user_reply("alice") is False
        assert storage.get_user_reply("nobody") is False
        assert storage.list_users()[0]["reply"] is False

    def test_database_of_an_older_version(self, tmp_path):
        path = tmp_path / "old.db"
        connection = sqlite3.connect(path)
        connection.executescript(
            "CREATE TABLE users (name TEXT PRIMARY KEY, max_size INTEGER NOT NULL, "
            "created_at REAL NOT NULL);"
            "INSERT INTO users VALUES ('alice', 1000, 0);"
        )
        connection.commit()
        connection.close()
        storage = Storage(str(path))
        assert storage.get_user_reply("alice") is False
        storage.set_user("alice", 1000, reply=True)
        assert storage.get_user_reply("alice") is True


# --------------------------------------------------------------------------- command line


class TestCli:
    def test_help_lists_the_options(self):
        output = CliRunner().invoke(cli, ["--help"]).output
        for option in (
            "--reply-relay",
            "--reply-from",
            "--reply-user",
            "--reply-password",
            "--reply-security",
        ):
            assert option in output

    @pytest.mark.parametrize("relay", ["host:xyz", "host:99999", ":25"])
    def test_invalid_relay_is_a_usage_error(self, relay):
        result = CliRunner().invoke(cli, ["--reply-relay", relay])
        assert result.exit_code == 2
        assert "--reply-relay" in result.output

    def test_invalid_security(self):
        result = CliRunner().invoke(cli, ["--reply-security", "tls"])
        assert result.exit_code == 2
