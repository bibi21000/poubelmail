"""Command line interface."""

from __future__ import annotations

import os
import signal
import smtplib
import subprocess
import sys
import time

import pytest
from click.testing import CliRunner

from conftest import make_message
from poubelmail import __version__
from poubelmail.cli import cli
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
        "--auth-required",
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
        with smtplib.SMTP("127.0.0.1", smtp_port) as smtp:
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
