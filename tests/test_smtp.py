"""SMTP behaviour: delivery, special users, limits, authentication, protocol fidelity."""

from __future__ import annotations

import asyncio
import shutil
import smtplib
import socket
import ssl
import subprocess
from types import SimpleNamespace

import pytest

from conftest import make_message
from poubelmail.smtp import Fault, special_fault
from poubelmail_client import PoubelmailClient


def body_of(size: int) -> str:
    """A message of about ``size`` bytes made of short lines (SMTP lines are limited to 1000)."""
    line = "x" * 70 + "\r\n"
    return "Subject: big\r\n\r\n" + line * (size // len(line))


def raw_dialog(port: int, *lines: str, full: bool = False) -> list[str]:
    """Send raw SMTP lines and return one reply per line (the greeting excluded).

    A multi-line reply (such as the EHLO one) is reduced to its last line, unless ``full`` is
    true: then every reply line is returned.
    """
    replies: list[str] = []
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        reader = sock.makefile("rb")
        reader.readline()  # greeting
        for line in lines:
            sock.sendall(line.encode() + b"\r\n")
            while True:
                reply = reader.readline().decode().rstrip()
                if full or reply[3:4] != "-":
                    replies.append(reply)
                if reply[3:4] != "-":
                    break
    return replies


class TestDelivery:
    def test_message_is_stored_in_the_recipient_box(self, smtp, client):
        smtp.send_message(make_message(subject="Welcome", to="alice@example.com"))
        (message,) = client.wait_for_messages("alice", subject="Welcome", timeout=3)
        assert message.text.strip() == "Hello, world!"
        assert message.mail_from == "sender@example.org"
        assert message.rcpt_to == "alice@example.com"

    def test_box_is_the_lowercased_local_part_whatever_the_domain(self, smtp, client):
        smtp.send_message(make_message(subject="One", to="Alice@One.com"))
        smtp.send_message(make_message(subject="Two", to="alice@two.org"))
        messages = client.list_messages("alice")
        assert sorted(m.subject for m in messages) == ["One", "Two"]

    def test_multiple_recipients_each_get_a_copy(self, smtp, client):
        smtp.send_message(make_message(to=["alice@a.com", "bob@b.com", "carol@c.com"]))
        for name in ("alice", "bob", "carol"):
            (message,) = client.wait_for_messages(name, timeout=3)
            assert message.rcpt_tos == ["alice@a.com", "bob@b.com", "carol@c.com"]

    def test_recipients_of_the_same_box_get_a_single_copy(self, smtp, client):
        smtp.send_message(make_message(to=["alice@a.com", "alice@b.com"]))
        assert len(client.list_messages("alice")) == 1

    def test_bcc_recipients_are_stored_too(self, smtp, client):
        smtp.sendmail("s@x.org", ["bcc@x.org"], "Subject: Secret\r\n\r\nbody\r\n")
        (message,) = client.wait_for_messages("bcc", timeout=3)
        assert message.subject == "Secret"

    def test_trace_headers_are_added(self, smtp, client):
        smtp.send_message(make_message(subject="Trace"))
        (message,) = client.wait_for_messages("alice", timeout=3)
        assert message.header("Return-Path") == "<sender@example.org>"
        assert "poubelmail.test" in message.header("Received")

    def test_utf8_subject_and_body(self, smtp, client):
        smtp.send_message(make_message(subject="Café ☕ résumé", body="Voilà — ça marche"))
        (message,) = client.wait_for_messages("alice", timeout=3)
        assert message.subject == "Café ☕ résumé"
        assert "ça marche" in message.text

    def test_dot_stuffing_is_reversed(self, smtp, client):
        smtp.sendmail("s@x.org", ["dots@x.org"], "Subject: Dots\r\n\r\n.hidden\r\n..two\r\n")
        (message,) = client.wait_for_messages("dots", timeout=3)
        assert message.text.splitlines() == [".hidden", "..two"]

    def test_postmaster_without_domain_is_accepted(self, server, client):
        replies = raw_dialog(
            server.config.smtp_port,
            "EHLO t",
            "MAIL FROM:<a@b.c>",
            "RCPT TO:<postmaster>",
            "DATA",
            "Subject: pm\r\n\r\nx\r\n.",
            "QUIT",
        )
        assert replies[-1].startswith("221")
        assert client.list_messages("postmaster")

    def test_null_sender_is_accepted(self, server, client):
        replies = raw_dialog(
            server.config.smtp_port,
            "EHLO t",
            "MAIL FROM:<>",
            "RCPT TO:<bounce@x.org>",
            "DATA",
            "Subject: bounce\r\n\r\nx\r\n.",
            "QUIT",
        )
        assert any(r.startswith("250 2.0.0 OK: queued") for r in replies)
        (message,) = client.wait_for_messages("bounce", timeout=3)
        assert message.mail_from == ""
        assert message.header("Return-Path") == "<>"

    def test_attachment_is_stored(self, smtp, client):
        msg = make_message(attachment=("report.pdf", b"%PDF-data", "application/pdf"))
        smtp.send_message(msg)
        (message,) = client.wait_for_messages("alice", timeout=3)
        assert [(a.filename, a.size) for a in message.attachments] == [("report.pdf", 9)]
        assert client.get_attachment("alice", message.id, 0) == b"%PDF-data"


class TestProtocolFidelity:
    def test_sequence_errors(self, server):
        port = server.config.smtp_port
        assert raw_dialog(port, "MAIL FROM:<a@b.c>")[0].startswith("503")  # needs HELO/EHLO
        replies = raw_dialog(port, "EHLO t", "RCPT TO:<a@b.c>", "DATA")
        assert replies[-2].startswith("503")  # RCPT before MAIL
        assert replies[-1].startswith("503")  # DATA before RCPT

    def test_syntax_errors(self, server):
        port = server.config.smtp_port
        replies = raw_dialog(port, "EHLO t", "MAIL FROM:", "MAIL FROM:<a@b.c>", "RCPT TO:<>")
        assert replies[1].startswith("501")
        assert replies[-1].startswith("501")

    def test_nested_mail_command_is_refused(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.c>", "MAIL FROM:<d@e.f>"
        )
        assert replies[-1].startswith("503")

    def test_rset_clears_the_transaction(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.c>", "RSET", "RCPT TO:<x@y.z>"
        )
        assert replies[-2].startswith("250")
        assert replies[-1].startswith("503")

    def test_ehlo_advertises_size_and_auth_only_on_the_auth_port(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        main = raw_dialog(server.config.smtp_port, "EHLO t", full=True)
        assert any(r.startswith("250-SIZE 102400") for r in main)
        assert not any("AUTH" in r for r in main)
        secured = raw_dialog(server.config.auth_port, "EHLO t", full=True)
        assert any(r.startswith("250-SIZE 102400") for r in secured)
        assert any("AUTH" in r for r in secured)

    def test_unknown_command(self, server):
        assert raw_dialog(server.config.smtp_port, "FOO")[0].startswith("500")

    def test_noop_vrfy_and_quit(self, server):
        replies = raw_dialog(server.config.smtp_port, "NOOP", "VRFY a@b.c", "QUIT")
        assert replies[0].startswith("250")
        assert replies[1][:3] in {"250", "252"}
        assert replies[2].startswith("221")

    def test_several_messages_on_one_connection(self, smtp, client):
        for i in range(3):
            smtp.send_message(make_message(subject=f"msg {i}"))
        assert len(client.list_messages("alice")) == 3


class TestSpecialUsers:
    def test_notexist_user_is_rejected_with_550(self, smtp):
        with pytest.raises(smtplib.SMTPRecipientsRefused) as info:
            smtp.send_message(make_message(to="notexist-bob@example.com"))
        code, text = info.value.recipients["notexist-bob@example.com"]
        assert code == 550
        assert b"User unknown" in text

    def test_boxfull_user_is_rejected_with_552(self, smtp):
        with pytest.raises(smtplib.SMTPRecipientsRefused) as info:
            smtp.send_message(make_message(to="boxfull@example.com"))
        code, text = info.value.recipients["boxfull@example.com"]
        assert code == 552
        assert b"Mailbox full" in text

    @pytest.mark.parametrize("code", [421, 450, 451, 452, 503, 550, 554])
    def test_error_user_returns_the_requested_code(self, smtp, code):
        address = f"error{code}-test@example.com"
        with pytest.raises(smtplib.SMTPRecipientsRefused) as info:
            smtp.send_message(make_message(to=address))
        assert info.value.recipients[address][0] == code

    @pytest.mark.parametrize("name", ["error", "error99", "error250", "error999", "errorabc"])
    def test_invalid_error_codes_are_regular_mailboxes(self, smtp, client, name):
        smtp.send_message(make_message(subject="ok", to=f"{name}@example.com"))
        assert len(client.list_messages(name)) == 1

    def test_special_names_are_case_insensitive(self, smtp):
        with pytest.raises(smtplib.SMTPRecipientsRefused):
            smtp.send_message(make_message(to="NotExist@example.com"))

    def test_rejection_is_recorded_in_the_sender_box(self, smtp, client):
        with pytest.raises(smtplib.SMTPRecipientsRefused):
            smtp.send_message(make_message(sender="Dev@app.test", to="notexist1@example.com"))
        (record,) = client.list_messages("dev")
        assert record.rejected
        assert record.smtp_code == 550
        assert record.rcpt_to == "notexist1@example.com"
        assert record.mail_from == "Dev@app.test"
        full = client.get_message("dev", record.id)
        assert full.header("X-Poubelmail-Smtp-Code") == "550"
        assert "User unknown" in full.text

    def test_partial_rejection_delivers_to_valid_recipients(self, smtp, client):
        refused = smtp.sendmail(
            "dev@app.test",
            ["alice@x.org", "notexist@x.org", "error451@x.org"],
            "Subject: partial\r\n\r\nbody\r\n",
        )
        assert set(refused) == {"notexist@x.org", "error451@x.org"}
        assert len(client.list_messages("alice", kind="message")) == 1
        assert len(client.list_messages("dev", kind="rejected")) == 2

    def test_all_recipients_rejected_means_no_data(self, smtp):
        with pytest.raises(smtplib.SMTPRecipientsRefused):
            smtp.sendmail("a@b.c", ["notexist@x.org"], "Subject: x\r\n\r\nx\r\n")

    def test_rejection_with_null_sender_goes_to_mailer_daemon(self, server, client):
        raw_dialog(server.config.smtp_port, "EHLO t", "MAIL FROM:<>", "RCPT TO:<notexist@x.org>")
        assert client.list_messages("mailer-daemon", kind="rejected")


class TestConnectionFailures:
    """``disconnect*``, ``dataerror*``, ``noconnect*`` and ``heloerror*`` mailboxes."""

    @staticmethod
    def connect(server) -> smtplib.SMTP:
        return smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=5)

    def send(self, server, to: str, sender: str = "dev@app.test") -> None:
        with self.connect(server) as smtp:
            smtp.send_message(make_message(sender=sender, to=to))

    def warnings(self, server) -> list[str]:
        return [e.message for e in server.logs.entries(level="warning")]

    # ------------------------------------------------------------ disconnect

    def test_disconnect_drops_the_connection(self, server, client):
        with pytest.raises(smtplib.SMTPServerDisconnected):
            self.send(server, "disconnect-1@example.com")
        assert client.list_messages("disconnect-1") == []

    def test_disconnect_is_recorded_for_the_sender_and_logged(self, server, client):
        with pytest.raises(smtplib.SMTPServerDisconnected):
            self.send(server, "disconnect-2@example.com", sender="Dev@app.test")
        (record,) = client.list_messages("dev")
        assert record.rejected
        assert record.smtp_code is None
        assert record.rcpt_to == "disconnect-2@example.com"
        assert "Connection dropped" in record.subject
        assert any(
            "simulated disconnect" in m and "disconnect-2" in m for m in self.warnings(server)
        )

    def test_disconnect_only_hurts_the_connection_that_names_it(self, server, client):
        with pytest.raises(smtplib.SMTPServerDisconnected):
            self.send(server, "disconnect-3@example.com")
        self.send(server, "alice@example.com")
        assert len(client.list_messages("alice")) == 1

    def test_disconnect_after_a_valid_recipient_delivers_nothing(self, server, client):
        with self.connect(server) as smtp:
            smtp.ehlo()
            smtp.mail("dev@app.test")
            assert smtp.rcpt("alice@example.com")[0] == 250
            with pytest.raises(smtplib.SMTPServerDisconnected):
                smtp.rcpt("disconnect-4@example.com")
        assert client.list_messages("alice") == []

    def test_disconnect_with_the_null_sender_goes_to_mailer_daemon(self, server, client):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<>", "RCPT TO:<disconnect-5@x.org>"
        )
        assert replies[-1] == ""  # no reply to RCPT TO: the connection is closed
        assert client.list_messages("mailer-daemon", kind="rejected")

    # ------------------------------------------------------------ dataerror

    def test_dataerror_raises_smtp_data_error_with_554(self, server, client):
        with pytest.raises(smtplib.SMTPDataError) as info:
            self.send(server, "dataerror-1@example.com")
        assert info.value.smtp_code == 554
        assert b"simulated dataerror" in info.value.smtp_error
        assert client.list_messages("dataerror-1") == []

    @pytest.mark.parametrize("code", [421, 451, 452, 500, 550, 554])
    def test_dataerror_accepts_a_code(self, server, code):
        with pytest.raises(smtplib.SMTPDataError) as info:
            self.send(server, f"dataerror{code}@example.com")
        assert info.value.smtp_code == code

    @pytest.mark.parametrize("name", ["dataerror99", "dataerror250", "dataerror999"])
    def test_dataerror_ignores_an_invalid_code(self, server, name):
        with pytest.raises(smtplib.SMTPDataError) as info:
            self.send(server, f"{name}@example.com")
        assert info.value.smtp_code == 554

    def test_dataerror_accepts_the_recipient_and_fails_after_data(self, server):
        with self.connect(server) as smtp:
            smtp.ehlo()
            smtp.mail("dev@app.test")
            assert smtp.rcpt("dataerror-2@example.com")[0] == 250
            assert smtp.docmd("DATA")[0] == 354

    def test_dataerror_refuses_the_message_for_every_recipient(self, server, client):
        with self.connect(server) as smtp, pytest.raises(smtplib.SMTPDataError):
            smtp.sendmail(
                "dev@app.test",
                ["alice@example.com", "dataerror-3@example.com"],
                "Subject: both\r\n\r\nbody\r\n",
            )
        assert client.list_messages("alice") == []

    def test_dataerror_is_recorded_for_the_sender_and_logged(self, server, client):
        with pytest.raises(smtplib.SMTPDataError):
            self.send(server, "dataerror451-4@example.com", sender="Dev@app.test")
        (record,) = client.list_messages("dev")
        assert record.rejected
        assert record.smtp_code == 451
        assert "DATA" in record.subject
        assert any("simulated dataerror" in m and "451" in m for m in self.warnings(server))

    def test_connection_survives_a_dataerror(self, server, client):
        with self.connect(server) as smtp:
            with pytest.raises(smtplib.SMTPDataError):
                smtp.send_message(make_message(to="dataerror-5@example.com"))
            smtp.send_message(make_message(subject="next", to="alice@example.com"))
        assert len(client.list_messages("alice")) == 1

    # ------------------------------------------------------------ noconnect (port + 2)

    def test_noconnect_port_refuses_the_connection(self, server):
        with pytest.raises(smtplib.SMTPConnectError) as info:
            smtplib.SMTP("127.0.0.1", server.config.noconnect_port, timeout=5)
        assert info.value.smtp_code == 421
        assert b"simulated noconnect" in info.value.smtp_error

    def test_noconnect_port_refuses_every_connection(self, server):
        for _ in range(3):
            with pytest.raises(smtplib.SMTPConnectError):
                smtplib.SMTP("127.0.0.1", server.config.noconnect_port, timeout=5)

    def test_noconnect_port_is_smtp_port_plus_two(self, server):
        assert server.config.noconnect_port == server.config.smtp_port + 2

    def test_noconnect_does_not_disturb_the_main_port(self, server, client):
        with pytest.raises(smtplib.SMTPConnectError):
            smtplib.SMTP("127.0.0.1", server.config.noconnect_port, timeout=5)
        self.send(server, "alice@example.com")
        assert len(client.list_messages("alice")) == 1

    def test_noconnect_is_logged(self, server):
        with pytest.raises(smtplib.SMTPConnectError):
            smtplib.SMTP("127.0.0.1", server.config.noconnect_port, timeout=5)
        assert any("simulated noconnect: refusing" in m for m in self.warnings(server))

    # ------------------------------------------------------------ heloerror (port + 3)

    def test_heloerror_port_refuses_ehlo_and_helo(self, server):
        smtp = smtplib.SMTP("127.0.0.1", server.config.heloerror_port, timeout=5)  # greeting ok
        with smtp, pytest.raises(smtplib.SMTPHeloError) as info:
            smtp.send_message(make_message(to="alice@example.com"))
        assert info.value.smtp_code == 550
        assert b"simulated heloerror" in info.value.smtp_error

    def test_heloerror_port_keeps_the_session_open(self, server):
        with smtplib.SMTP("127.0.0.1", server.config.heloerror_port, timeout=5) as smtp:
            assert smtp.ehlo()[0] == 550
            assert smtp.helo()[0] == 550
            assert smtp.mail("dev@app.test")[0] == 503  # no valid EHLO/HELO: bad sequence
            assert smtp.noop()[0] == 250

    def test_heloerror_port_is_smtp_port_plus_three(self, server):
        assert server.config.heloerror_port == server.config.smtp_port + 3

    def test_heloerror_does_not_disturb_the_main_port(self, server, client):
        smtp = smtplib.SMTP("127.0.0.1", server.config.heloerror_port, timeout=5)
        with smtp, pytest.raises(smtplib.SMTPHeloError):
            smtp.ehlo_or_helo_if_needed()
        self.send(server, "alice@example.com")
        assert len(client.list_messages("alice")) == 1

    def test_heloerror_is_logged(self, server):
        with smtplib.SMTP("127.0.0.1", server.config.heloerror_port, timeout=5) as smtp:
            smtp.ehlo()
        assert any("simulated heloerror: refusing EHLO" in m for m in self.warnings(server))

    def test_the_failure_ports_do_not_store_anything(self, server, client):
        raw_dialog(server.config.heloerror_port, "EHLO t", "MAIL FROM:<a@b.org>")
        assert client.boxes() == []

    def test_a_busy_failure_port_disables_only_that_simulation(self, make_server):
        from poubelmail_client.pytest_plugin import _free_smtp_port

        base = _free_smtp_port()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", base + 2))
            blocker.listen()
            server = make_server(smtp_port=base)
            assert server.smtp.failure_ports == {"heloerror": base + 3}
            with smtplib.SMTP("127.0.0.1", base, timeout=5) as smtp:
                assert smtp.noop()[0] == 250
        assert any("noconnect simulation is disabled" in m for m in self.warnings(server))

    # ------------------------------------------------------------ names

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("disconnect", True),
            ("disconnect1", True),
            ("dataerror", True),
            ("noconnect", False),
            ("heloerror", False),
            ("helo", False),
            ("data", False),
        ],
    )
    def test_names_are_matched_on_the_prefix(self, name, expected):
        assert (special_fault(name) is not None) is expected

    def test_special_fault_parsing(self):
        assert special_fault("dataerror") == Fault("dataerror", 554)
        assert special_fault("dataerror451x") == Fault("dataerror", 451)
        assert special_fault("disconnect421") == Fault("disconnect", 0)
        assert special_fault("noconnect") is None
        assert special_fault("heloerror") is None
        assert special_fault("error451") is None
        assert special_fault("alice") is None

    def test_mixed_case_names_work(self, server):
        with pytest.raises(smtplib.SMTPServerDisconnected):
            self.send(server, "DisConnect@example.com")


class TestSizeLimits:
    def test_message_above_the_default_limit_is_refused(self, make_server):
        server = make_server(max_size=2048)
        with (
            smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp,
            pytest.raises(smtplib.SMTPResponseException) as info,
        ):
            smtp.sendmail("a@b.c", ["x@y.z"], body_of(5000))
        assert info.value.smtp_code == 552

    def test_declared_size_is_checked_at_mail_from(self, server):
        replies = raw_dialog(server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.c> SIZE=999999999")
        assert replies[-1].startswith("552")

    def test_message_at_the_limit_is_accepted(self, smtp, client):
        smtp.sendmail("a@b.c", ["big@y.z"], body_of(90_000))
        assert client.list_messages("big")

    def test_per_user_limit_below_the_default(self, smtp, client):
        client.create_user("small", "1k")
        # smtplib declares SIZE= in MAIL FROM, so the recipient is refused at RCPT time.
        with pytest.raises(smtplib.SMTPRecipientsRefused) as info:
            smtp.sendmail("a@b.c", ["small@y.z"], body_of(3000))
        assert info.value.recipients["small@y.z"][0] == 552
        assert not client.list_messages("small", kind="message")
        # ...and the rejection is recorded in the sender's box
        assert client.list_messages("a", kind="rejected")

    def test_size_is_checked_after_data_when_it_was_not_declared(self, smtp, client):
        client.create_user("small", "1k")
        smtp.ehlo()
        assert smtp.mail("a@b.c")[0] == 250  # no SIZE= parameter
        assert smtp.rcpt("small@y.z")[0] == 250
        code, text = smtp.data(body_of(3000))
        assert code == 552
        assert b"5.3.4" in text
        assert not client.list_messages("small", kind="message")
        assert client.list_messages("a", kind="rejected")

    def test_per_user_limit_above_the_default(self, client):
        client.create_user("large", "500k")
        # a new connection sees the raised ceiling
        with smtplib.SMTP("127.0.0.1", client.health()["smtp_port"]) as smtp:
            smtp.sendmail("a@b.c", ["large@y.z"], body_of(200_000))
        assert client.list_messages("large")

    def test_declared_size_above_the_user_limit_is_rejected_at_rcpt(self, server, client):
        client.create_user("tiny", 500)
        replies = raw_dialog(
            server.config.smtp_port,
            "EHLO t",
            "MAIL FROM:<a@b.c> SIZE=5000",
            "RCPT TO:<tiny@y.z>",
        )
        assert replies[-1].startswith("552 5.3.4")

    def test_too_big_for_one_recipient_refuses_the_whole_message(self, smtp, client):
        client.create_user("small2", "1k")
        smtp.ehlo()
        smtp.mail("a@b.c")  # no SIZE= parameter, so the limits are only checked after DATA
        assert smtp.rcpt("small2@y.z")[0] == 250
        assert smtp.rcpt("other@y.z")[0] == 250
        assert smtp.data(body_of(3000))[0] == 552
        assert not client.list_messages("other")
        assert not client.list_messages("small2", kind="message")

    def test_declared_size_only_rejects_the_recipients_that_cannot_take_it(self, smtp, client):
        client.create_user("small3", "1k")
        refused = smtp.sendmail("a@b.c", ["small3@y.z", "other3@y.z"], body_of(3000))
        assert set(refused) == {"small3@y.z"}
        assert len(client.list_messages("other3", kind="message")) == 1


class TestInvalidSyntax:
    """Invalid addresses and parameters are refused, like a real server does."""

    @pytest.mark.parametrize(
        "recipient",
        [
            "<not an address>",
            "<alice>",
            "<alice@>",
            "<@x.org>",
            "<a b@x.org>",
            "<a..b@x.org>",
            "<.a@x.org>",
            "<a.@x.org>",
            "<a@-x.org>",
            "<a@x_y.org>",
            "<a@[bad]>",
            '<"unterminated@x.org>',
            "alice@x.org",
            "<alice@x.org",
            "<>",
            "< a@x.org >",
            "<a@x.org>,<b@x.org>",
            "<" + "a" * 65 + "@x.org>",
            "<a\x00b@x.org>",
            "<é@x.org>",
        ],
    )
    def test_invalid_recipient_is_refused(self, server, recipient):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.org>", f"RCPT TO:{recipient}"
        )
        assert replies[-1].startswith("501 5.1.3 Bad recipient address syntax"), replies[-1]

    @pytest.mark.parametrize(
        "sender",
        ["<not valid>", "<alice>", "<a@>", "<a b@c.org>", "a@b.org", "<a@b.org", "<a@x_y>"],
    )
    def test_invalid_sender_is_refused(self, server, sender):
        replies = raw_dialog(server.config.smtp_port, "EHLO t", f"MAIL FROM:{sender}")
        assert replies[-1].startswith("501 5.1.7 Bad sender address syntax"), replies[-1]

    def test_the_reply_explains_what_is_wrong(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.org>", "RCPT TO:<a..b@x.org>"
        )
        assert "doubled dot" in replies[-1]

    def test_duplicate_and_malformed_parameters(self, server):
        port = server.config.smtp_port
        assert raw_dialog(port, "EHLO t", "MAIL FROM:<a@b.org> BODY=7BIT BODY=8BITMIME")[
            -1
        ].startswith("501 5.5.4")
        assert raw_dialog(port, "EHLO t", "MAIL FROM:<a@b.org>  SIZE=10")[-1].startswith(
            "501 5.5.4"
        )
        assert raw_dialog(port, "EHLO t", "MAIL FROM:<a@b.org> SIZE=10 SIZE=20")[-1].startswith(
            "501 5.5.4"
        )
        replies = raw_dialog(
            port, "EHLO t", "MAIL FROM:<a@b.org>", "RCPT TO:<a@x.org> NOTIFY=NEVER NOTIFY=NEVER"
        )
        assert replies[-1].startswith("501 5.5.4")

    @pytest.mark.parametrize("hostname", ["bad host name", "[bad]", "[1.2.3.4"])
    @pytest.mark.parametrize("command", ["EHLO", "HELO"])
    def test_invalid_helo_is_refused(self, server, command, hostname):
        replies = raw_dialog(server.config.smtp_port, f"{command} {hostname}")
        assert replies[-1].startswith(f"501 5.5.4 Syntax: {command} hostname")

    @pytest.mark.parametrize(
        "hostname", ["localhost", "my_container", "[127.0.0.1]", "mail.example.org"]
    )
    def test_usual_helo_names_are_accepted(self, server, hostname):
        assert raw_dialog(server.config.smtp_port, f"EHLO {hostname}")[-1].startswith("250")

    @pytest.mark.parametrize(
        "recipient",
        [
            "<alice@example.org>",
            "<Alice.Smith+tag@sub.example.com>",
            "<a@localhost>",
            "<a@[1.2.3.4]>",
            "<a@[IPv6:::1]>",
            '<"quoted local"@x.org>',
            "<postmaster>",
            "<@r1.org,@r2.org:a@x.org>",
            "<a@x.org> NOTIFY=NEVER",
        ],
    )
    def test_valid_recipients_are_still_accepted(self, server, recipient):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.org>", f"RCPT TO:{recipient}"
        )
        assert replies[-1].startswith(("250", "555")), replies[-1]  # 555: unsupported parameter

    def test_space_after_the_colon_is_tolerated(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM: <a@b.org>", "RCPT TO: <c@d.org>"
        )
        assert replies[-2].startswith("250")
        assert replies[-1].startswith("250")

    def test_keywords_are_case_insensitive(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "ehlo t", "mail from:<a@b.org>", "rcpt to:<c@d.org>"
        )
        assert replies[-1].startswith("250")

    def test_smtputf8_allows_non_ascii_addresses(self, server, client):
        replies = raw_dialog(
            server.config.smtp_port,
            "EHLO t",
            "MAIL FROM:<a@b.org> SMTPUTF8",
            "RCPT TO:<é@example.org>",
            "DATA",
            "Subject: utf8\r\n\r\nx\r\n.",
        )
        assert replies[-3].startswith("250")
        assert replies[-1].startswith("250")
        assert client.list_messages("é")

    def test_a_refused_recipient_does_not_spoil_the_transaction(self, server, client):
        replies = raw_dialog(
            server.config.smtp_port,
            "EHLO t",
            "MAIL FROM:<a@b.org>",
            "RCPT TO:<oops>",
            "RCPT TO:<good@x.org>",
            "DATA",
            "Subject: still delivered\r\n\r\nx\r\n.",
        )
        assert replies[-4].startswith("501")
        assert replies[-1].startswith("250 2.0.0 OK")
        assert [m.subject for m in client.list_messages("good")] == ["still delivered"]
        assert client.list_messages("oops") == []

    def test_nothing_is_stored_for_an_invalid_recipient(self, smtp, client):
        with pytest.raises(smtplib.SMTPRecipientsRefused) as info:
            smtp.sendmail("dev@app.test", ["alice"], "Subject: x\r\n\r\nx\r\n")
        assert info.value.recipients["alice"][0] == 501
        assert client.list_messages("alice") == []
        # a syntax error is not a simulated rejection: no envelope is recorded for the sender
        assert client.list_messages("dev") == []

    def test_syntax_is_checked_before_the_special_user_rules(self, server):
        replies = raw_dialog(
            server.config.smtp_port, "EHLO t", "MAIL FROM:<a@b.org>", "RCPT TO:<notexist>"
        )
        assert replies[-1].startswith("501")

    def test_sequence_errors_keep_priority_over_syntax_errors(self, server):
        port = server.config.smtp_port
        assert raw_dialog(port, "MAIL FROM:<not valid>")[-1].startswith(
            "503 Error: send HELO first"
        )
        assert raw_dialog(port, "EHLO t", "RCPT TO:<not valid>")[-1].startswith(
            "503 Error: need MAIL"
        )
        replies = raw_dialog(port, "EHLO t", "MAIL FROM:<a@b.org>", "MAIL FROM:<d@e.org>")
        assert replies[-1].startswith("503 Error: nested MAIL")

    def test_authentication_has_priority_over_syntax_errors(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        replies = raw_dialog(server.config.auth_port, "EHLO t", "MAIL FROM:<not valid>")
        assert replies[-1].startswith("530 5.7.0")

    def test_help_still_documents_the_commands(self, server):
        port = server.config.smtp_port
        assert "MAIL FROM: <address>" in raw_dialog(port, "HELP MAIL")[-1]
        assert "RCPT TO: <address>" in raw_dialog(port, "HELP RCPT")[-1]
        assert "EHLO hostname" in raw_dialog(port, "HELP EHLO")[-1]


class TestAuthentication:
    """The main port never asks for authentication; port + 1 always does."""

    def test_the_main_port_has_no_authentication(self, smtp, client, server):
        assert "auth" not in smtp.ehlo()[1].decode().lower()
        smtp.send_message(make_message())
        assert client.list_messages("alice")

    def test_the_main_port_ignores_the_credentials(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp:
            with pytest.raises(smtplib.SMTPNotSupportedError):
                smtp.login("bob", "secret")
            smtp.send_message(make_message())  # anonymous mail is fine

    def test_the_auth_port_is_the_smtp_port_plus_one(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        assert server.config.auth_port == server.config.smtp_port + 1
        assert server.smtp.auth_running

    def test_auth_port_rejects_anonymous_mail(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        with smtplib.SMTP("127.0.0.1", server.config.auth_port) as smtp:
            with pytest.raises(smtplib.SMTPSenderRefused) as info:
                smtp.send_message(make_message())
            assert info.value.smtp_code == 530

    @pytest.mark.parametrize("mechanism", ["PLAIN", "LOGIN"])
    def test_valid_credentials(self, make_server, mechanism):
        server = make_server(auth_users={"bob": "secret"})
        client = PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")
        with smtplib.SMTP("127.0.0.1", server.config.auth_port) as smtp:
            smtp.ehlo()
            smtp.user, smtp.password = "bob", "secret"
            smtp.auth(mechanism, smtp.auth_plain if mechanism == "PLAIN" else smtp.auth_login)
            smtp.send_message(make_message())
        (message,) = client.wait_for_messages("alice", timeout=3)
        assert message.header("Received").count("ESMTPA") == 1

    def test_wrong_password(self, make_server):
        server = make_server(auth_users={"bob": "secret"})
        with (
            smtplib.SMTP("127.0.0.1", server.config.auth_port) as smtp,
            pytest.raises(smtplib.SMTPAuthenticationError) as info,
        ):
            smtp.login("bob", "nope")
        assert info.value.smtp_code == 535

    def test_every_connection_is_refused_while_no_credential_is_defined(self, make_server):
        server = make_server()
        for _ in range(2):
            with pytest.raises(smtplib.SMTPConnectError) as info:
                smtplib.SMTP("127.0.0.1", server.config.auth_port, timeout=5)
            assert info.value.smtp_code == 421
            assert b"No SMTP credential" in info.value.smtp_error
        warnings = [e.message for e in server.logs.entries(level="warning")]
        assert any("no credential is defined" in m for m in warnings)

    def test_credentials_created_through_the_api_open_the_port(self, make_server):
        server = make_server()
        client = PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")
        with pytest.raises(smtplib.SMTPConnectError):
            smtplib.SMTP("127.0.0.1", server.config.auth_port, timeout=5)
        client.set_auth("eve", "pw")
        with smtplib.SMTP("127.0.0.1", server.config.auth_port) as smtp:
            smtp.login("eve", "pw")
            smtp.send_message(make_message())
        assert client.list_messages("alice")
        with (
            smtplib.SMTP("127.0.0.1", server.config.auth_port) as smtp,
            pytest.raises(smtplib.SMTPAuthenticationError),
        ):
            smtp.login("eve", "bad")
        client.delete_auth("eve")  # no credential left: the port is closed again
        with pytest.raises(smtplib.SMTPConnectError):
            smtplib.SMTP("127.0.0.1", server.config.auth_port, timeout=5)

    def test_the_main_port_is_not_affected_by_the_auth_port(self, make_server):
        server = make_server()
        with pytest.raises(smtplib.SMTPConnectError):
            smtplib.SMTP("127.0.0.1", server.config.auth_port, timeout=5)
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port) as smtp:
            smtp.send_message(make_message())

    def test_a_busy_auth_port_disables_only_that_listener(self, make_server):
        from poubelmail_client.pytest_plugin import _free_smtp_port

        base = _free_smtp_port()
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", base + 1))
            blocker.listen()
            server = make_server(smtp_port=base, auth_users={"bob": "secret"})
            assert not server.smtp.auth_running
            with smtplib.SMTP("127.0.0.1", base, timeout=5) as smtp:
                assert smtp.noop()[0] == 250

    def test_starttls_is_offered_on_the_auth_port(self, make_server, tls_files):
        cert, key = tls_files
        server = make_server(tls_cert=cert, tls_key=key, auth_users={"bob": "secret"})
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with smtplib.SMTP("127.0.0.1", server.config.auth_port, timeout=10) as smtp:
            smtp.starttls(context=context)
            smtp.login("bob", "secret")
            smtp.send_message(make_message())


@pytest.fixture
def tls_files(tmp_path):
    """A self-signed certificate and its key (skipped when openssl is not available)."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl is not available")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=poubelmail.test", "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return str(cert), str(key)


class TestTls:
    def test_starttls_delivery_is_traced_as_esmtps(self, make_server, tls_files):
        cert, key = tls_files
        server = make_server(tls_cert=cert, tls_key=key)
        client = PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10) as smtp:
            smtp.starttls(context=context)
            smtp.send_message(make_message(subject="secure"))
        (message,) = client.wait_for_messages("alice", subject="secure", timeout=3)
        assert "ESMTPS" in message.header("Received")


class TestInternals:
    def test_an_out_of_range_failure_port_is_disabled(self, make_server):
        server = make_server(smtp_port=65535)
        assert server.smtp.failure_ports == {}
        assert not server.smtp.auth_running

    def test_make_server_retries_when_the_picked_port_is_taken(self, make_server, monkeypatch):
        import conftest

        real = conftest._free_smtp_port
        with socket.socket() as blocker:
            blocker.bind(("127.0.0.1", 0))
            taken = blocker.getsockname()[1]
            ports = iter([taken])
            monkeypatch.setattr(conftest, "_free_smtp_port", lambda: next(ports, None) or real())
            server = make_server()
        assert server.config.smtp_port != taken
        with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=5) as smtp:
            assert smtp.noop()[0] == 250

    def test_helo_without_a_hostname_is_a_syntax_error(self, server):
        (reply,) = raw_dialog(server.config.smtp_port, "HELO")
        assert reply.startswith("501")

    def test_the_null_path_is_refused_as_a_recipient(self, server):
        envelope = SimpleNamespace(mail_from="a@b.org", mail_options=[], rcpt_tos=[])
        for address in ("<>", "  "):
            reply = asyncio.run(server.smtp.handler.handle_RCPT(None, None, envelope, address, []))
            assert reply.startswith("501 5.1.3")

    def test_unknown_authentication_data_is_not_handled(self, server):
        result = server.smtp.handler.authenticate(None, None, None, "PLAIN", b"raw")
        assert result.success is False
        assert result.handled is False

    @pytest.mark.parametrize(
        ("coroutine", "transport"),
        [
            (None, None),
            (SimpleNamespace(done=lambda: True, cancel=lambda: pytest.fail("cancelled")), None),
        ],
    )
    def test_closing_a_connection_tolerates_missing_parts(self, coroutine, transport):
        from poubelmail.smtp import PoubelSMTP

        PoubelSMTP._close_connection(
            SimpleNamespace(_handler_coroutine=coroutine, transport=transport)
        )

    def test_closing_a_connection_cancels_the_coroutine_and_closes_the_transport(self):
        from poubelmail.smtp import PoubelSMTP

        calls = []
        PoubelSMTP._close_connection(
            SimpleNamespace(
                _handler_coroutine=SimpleNamespace(
                    done=lambda: False, cancel=lambda: calls.append("cancel")
                ),
                transport=SimpleNamespace(close=lambda: calls.append("close")),
            )
        )
        assert calls == ["cancel", "close"]
