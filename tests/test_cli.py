"""Command line interface."""

from __future__ import annotations

import logging
import os
import signal
import smtplib
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from click.testing import CliRunner

from conftest import make_message
from poubelmail import __version__
from poubelmail.cli import AUTH, SIZE, cli, configure_console_logging
from poubelmail_client import PoubelmailClient
from poubelmail_client.pytest_plugin import _free_port, _free_smtp_port


def test_help_documents_every_option():
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0
    for option in (
        "--host",
        "--smtp-port",
        "--web-port",
        "--db",
        "--retention-days",
        "--max-messages",
        "--max-size",
        "--hostname",
        "--auth",
        "--tls-cert",
        "--tls-key",
        "--log-level",
        "--log-buffer",
    ):
        assert option in result.output
    assert "9025" in result.output
    assert "9080" in result.output
    assert "notexist" in result.output


def test_version():
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


@pytest.mark.parametrize(
    "args",
    [
        ["--smtp-port", "70000"],
        ["--smtp-port", "abc"],
        ["--max-size", "huge"],
        ["--max-size", "0"],
        ["--retention-days", "-1"],
        ["--max-messages", "-3"],
        ["--log-buffer", "0"],
        ["--log-buffer", "many"],
        ["--auth", "nopassword"],
        ["--auth", "user:"],
        ["--tls-cert", "/does/not/exist"],
    ],
)
def test_invalid_options_are_refused(args):
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 2
    assert "Error" in result.output


def test_tls_options_must_go_together(tmp_path):
    cert = tmp_path / "cert.pem"
    cert.write_text("x")
    result = CliRunner().invoke(cli, ["--tls-cert", str(cert)])
    assert result.exit_code == 2
    assert "together" in result.output


def test_port_already_in_use_is_reported(server):
    result = CliRunner().invoke(
        cli,
        [
            "--smtp-port",
            str(server.config.smtp_port),
            "--web-port",
            str(_free_port()),
            "--db",
            ":memory:",
        ],
    )
    assert result.exit_code == 1
    assert "cannot start the server" in result.output


def wait_until_up(client: PoubelmailClient, process: subprocess.Popen, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"server exited early: {process.stdout.read()}")
        try:
            client.health()
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("server did not start")


def test_run_as_a_process_and_stop_with_sigterm(tmp_path):
    smtp_port, web_port = _free_smtp_port(), _free_port()
    env = dict(os.environ, POUBELMAIL_MAX_SIZE="50k", POUBELMAIL_AUTH="bob:secret eve:pw")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "poubelmail",
            "--smtp-port",
            str(smtp_port),
            "--web-port",
            str(web_port),
            "--db",
            str(tmp_path / "cli.db"),
            "--max-messages",
            "10",
            "--retention-days",
            "2",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        client = PoubelmailClient(f"http://127.0.0.1:{web_port}")
        wait_until_up(client, process)
        health = client.health()
        assert health["max_size"] == 50 * 1024
        assert health["max_messages"] == 10
        assert health["retention_days"] == 2
        assert sorted(a["username"] for a in client.auths()) == ["bob", "eve"]
        assert any("listening" in e.message for e in client.logs(level="info"))
        assert client.health()["status"] == "ok"
        with smtplib.SMTP("127.0.0.1", smtp_port + 1) as smtp:  # the authenticated port
            smtp.login("bob", "secret")
            smtp.send_message(make_message(subject="from the CLI"))
        (message,) = client.wait_for_messages("alice", subject="from the CLI", timeout=3)
        assert message.header("Received").count("ESMTPA") == 1
    finally:
        process.send_signal(signal.SIGTERM)
        try:
            output, _ = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            raise
    assert process.returncode == 0
    assert "shutting down" in output
    # the database outlives the process
    from poubelmail.storage import Storage

    assert Storage(str(tmp_path / "cli.db")).list_messages("alice")[0].subject == "from the CLI"


class FakeStopEvent:
    """Stands in for ``threading.Event`` so that ``cli`` returns once the checks are done."""

    callback = None

    def set(self) -> None:
        pass

    def wait(self) -> None:
        if FakeStopEvent.callback:
            FakeStopEvent.callback()


@pytest.fixture
def in_process_cli(monkeypatch):
    """Run the whole ``cli`` command in this process (so that it is measured)."""
    root = logging.getLogger()
    saved = (list(root.handlers), root.level, logging.getLogger("werkzeug").level)
    handlers: dict[int, object] = {}
    fake_signal = SimpleNamespace(
        SIGINT=signal.SIGINT,
        SIGTERM=signal.SIGTERM,
        signal=lambda number, handler: handlers.__setitem__(number, handler),
    )
    monkeypatch.setattr("poubelmail.cli.signal", fake_signal)
    monkeypatch.setattr("poubelmail.cli.threading", SimpleNamespace(Event=FakeStopEvent))
    FakeStopEvent.callback = None
    yield handlers
    FakeStopEvent.callback = None
    root.handlers[:] = saved[0]
    root.setLevel(saved[1])
    logging.getLogger("werkzeug").setLevel(saved[2])


def cli_args(tmp_path, *extra: str) -> list[str]:
    return [
        "--smtp-port", str(_free_smtp_port()),
        "--web-port", str(_free_port()),
        "--db", str(tmp_path / "cli.db"),
        *extra,
    ]  # fmt: skip


class TestInProcess:
    def test_a_full_run_reports_its_ports_and_shuts_down(self, in_process_cli, tmp_path):
        args = cli_args(tmp_path, "--auth", "bob:secret", "--log-level", "debug")
        web_port = args[args.index("--web-port") + 1]
        seen = {}

        def check():
            client = PoubelmailClient(f"http://127.0.0.1:{web_port}")
            seen["auths"] = [a["username"] for a in client.auths()]
            in_process_cli[signal.SIGTERM](signal.SIGTERM, None)  # the handler must not raise

        FakeStopEvent.callback = check
        result = CliRunner().invoke(cli, args)
        assert result.exit_code == 0, result.output
        assert f"poubelmail {__version__}" in result.output
        assert "failure ports: noconnect" in result.output
        assert "shutting down" in result.output
        assert "warning" not in result.output
        assert seen["auths"] == ["bob"]

    def test_reply_options_are_applied(self, in_process_cli, tmp_path):
        args = cli_args(
            tmp_path,
            "--reply-relay", "127.0.0.1:2525",
            "--reply-security", "NONE",
            "--reply-from", "me@poubelmail.test",
        )  # fmt: skip
        web_port = args[args.index("--web-port") + 1]
        seen = {}

        def check():
            client = PoubelmailClient(f"http://127.0.0.1:{web_port}")
            seen["health"] = client.health()
            seen["user"] = client.create_user("alice", reply=True)
            in_process_cli[signal.SIGTERM](signal.SIGTERM, None)

        FakeStopEvent.callback = check
        result = CliRunner().invoke(cli, args)
        assert result.exit_code == 0, result.output
        assert seen["health"]["reply_available"] is True
        assert seen["user"]["reply"] is True

    def test_the_obsolete_auth_required_option_is_ignored_with_a_warning(
        self, in_process_cli, tmp_path
    ):
        result = CliRunner().invoke(cli, cli_args(tmp_path, "--auth-required"))
        assert result.exit_code == 0, result.output
        assert "--auth-required is obsolete" in result.output
        assert "SMTP auth" in result.output

    def test_the_banner_shows_the_authenticated_port(self, in_process_cli, tmp_path):
        result = CliRunner().invoke(cli, cli_args(tmp_path))
        assert result.exit_code == 0, result.output
        assert "SMTP auth 127.0.0.1:" in result.output
        assert "--auth-required" not in CliRunner().invoke(cli, ["--help"]).output


class TestParamTypes:
    def test_size_accepts_an_integer_and_a_string(self):
        assert SIZE.convert(2048, None, None) == 2048
        assert SIZE.convert("2k", None, None) == 2048

    def test_auth_accepts_a_tuple_and_a_string(self):
        assert AUTH.convert(("bob", "pw"), None, None) == ("bob", "pw")
        assert AUTH.convert("bob:pw:with:colons", None, None) == ("bob", "pw:with:colons")


def test_console_logging_at_debug_keeps_werkzeug_verbose(in_process_cli):
    werkzeug = logging.getLogger("werkzeug")
    werkzeug.setLevel(logging.NOTSET)
    configure_console_logging("debug")
    assert werkzeug.level == logging.NOTSET
    configure_console_logging("warning")
    assert werkzeug.level == logging.WARNING
