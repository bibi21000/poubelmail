"""Shared fixtures.

The ``poubelmail_server`` fixture (and friends) come from the poubelmail pytest plugin; the
tests below use them on purpose, so they also exercise the public fixtures.
"""

from __future__ import annotations

import errno
import smtplib
from collections.abc import Callable, Iterator
from email.message import EmailMessage

import pytest

from poubelmail.cli import Server
from poubelmail.config import ServerConfig
from poubelmail_client import PoubelmailClient
from poubelmail_client.pytest_plugin import _free_port, _free_smtp_port


def make_message(
    subject: str = "Hello",
    sender: str = "sender@example.org",
    to: str | list[str] = "alice@example.com",
    body: str = "Hello, world!",
    html: str | None = None,
    attachment: tuple[str, bytes, str] | None = None,
) -> EmailMessage:
    """Build a test message. ``attachment`` is ``(filename, data, "maintype/subtype")``."""
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to if isinstance(to, str) else ", ".join(to)
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    if attachment:
        filename, data, mime = attachment
        maintype, _, subtype = mime.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return msg


@pytest.fixture
def make_server(tmp_path) -> Iterator[Callable[..., Server]]:
    """Factory of isolated servers on free ports (stopped at teardown)."""
    servers: list[Server] = []

    def factory(**overrides) -> Server:
        # A free port is only free until somebody else takes it: the port picked by
        # _free_smtp_port() can be grabbed (typically as the ephemeral source port of another
        # test's client socket) before the server binds it. Retry with fresh ports in that case,
        # unless the caller chose the ports.
        picks_ports = "smtp_port" not in overrides and "web_port" not in overrides
        for attempt in range(5):
            settings = {
                "host": "127.0.0.1",
                "smtp_port": _free_smtp_port(),
                "web_port": _free_port(),
                "db_path": str(tmp_path / f"test-{len(servers)}-{attempt}.db"),
                "hostname": "poubelmail.test",
            }
            settings.update(overrides)
            server = Server(ServerConfig(**settings))
            try:
                server.start()
            except OSError as exc:
                server.storage.close()
                server._release_logs()
                if exc.errno != errno.EADDRINUSE or not picks_ports or attempt == 4:
                    raise
                continue
            servers.append(server)
            return server
        raise AssertionError("unreachable")  # pragma: no cover

    yield factory
    for server in servers:
        server.stop()


@pytest.fixture
def server(make_server) -> Server:
    """A default isolated server."""
    return make_server()


@pytest.fixture
def client(server) -> PoubelmailClient:
    return PoubelmailClient(f"http://127.0.0.1:{server.config.web_port}")


@pytest.fixture
def smtp(server) -> Iterator[smtplib.SMTP]:
    """A connected SMTP client of the default server."""
    with smtplib.SMTP("127.0.0.1", server.config.smtp_port, timeout=10) as connection:
        yield connection
