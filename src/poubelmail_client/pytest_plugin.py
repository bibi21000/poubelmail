"""pytest fixtures for poubelmail.

The plugin is registered automatically (``pytest11`` entry point). Fixtures:

``poubelmail_server``  (session)
    Information about a running poubelmail: web URL, SMTP host and port, and a client.
    By default an embedded server is started on free ports (needs ``poubelmail[server]``).
    Set ``POUBELMAIL_URL`` (and optionally ``POUBELMAIL_SMTP_HOST`` / ``POUBELMAIL_SMTP_PORT``)
    to use an already running server instead, e.g. the Docker image.

``poubelmail_client``  (function)
    A :class:`~poubelmail_client.PoubelmailClient` connected to that server.

``poubelmail_box``  (function)
    A unique, empty :class:`~poubelmail_client.Mailbox`, cleared again after the test.
"""

from __future__ import annotations

import contextlib
import os
import socket
import urllib.parse
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from poubelmail_client.client import Mailbox, PoubelmailClient


@dataclass
class PoubelmailServerInfo:
    """Where to send mails and where to read them."""

    url: str
    smtp_host: str
    smtp_port: int
    client: PoubelmailClient

    @property
    def auth_port(self) -> int:
        """SMTP port that requires authentication (``/api/auths`` credentials)."""
        return self.smtp_port + 1

    @property
    def noconnect_port(self) -> int:
        """SMTP port whose connections are refused in the greeting (``SMTPConnectError``)."""
        return self.smtp_port + 2

    @property
    def heloerror_port(self) -> int:
        """SMTP port whose ``EHLO`` / ``HELO`` are refused (``SMTPHeloError``)."""
        return self.smtp_port + 3

    def smtp_connect(self):
        """Return a connected :class:`smtplib.SMTP` (the caller closes it)."""
        import smtplib

        return smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _free_smtp_port() -> int:
    """A free port whose three successors are free too (the auth and failure listeners)."""
    for _ in range(50):
        base = _free_port()
        if base > 65000:
            continue
        with contextlib.ExitStack() as stack:
            try:
                for port in (base + 1, base + 2, base + 3):
                    sock = stack.enter_context(socket.socket())
                    sock.bind(("127.0.0.1", port))
            except OSError:
                continue
        return base
    raise RuntimeError("cannot find four consecutive free ports")


@pytest.fixture(scope="session")
def poubelmail_server() -> Iterator[PoubelmailServerInfo]:
    """A running poubelmail server (external if POUBELMAIL_URL is set, embedded otherwise)."""
    external = os.environ.get("POUBELMAIL_URL")
    if external:
        parsed = urllib.parse.urlparse(external)
        info = PoubelmailServerInfo(
            url=external.rstrip("/"),
            smtp_host=os.environ.get("POUBELMAIL_SMTP_HOST", parsed.hostname or "127.0.0.1"),
            smtp_port=int(os.environ.get("POUBELMAIL_SMTP_PORT", "9025")),
            client=PoubelmailClient(external),
        )
        info.client.health()  # fail early when the server is unreachable
        yield info
        return

    try:
        from poubelmail.cli import Server
        from poubelmail.config import ServerConfig
    except ImportError:
        pytest.skip(
            "the poubelmail server is not installed: use 'pip install poubelmail[server]' "
            "or set POUBELMAIL_URL to a running server"
        )

    config = ServerConfig(
        host="127.0.0.1",
        smtp_port=_free_smtp_port(),
        web_port=_free_port(),
        db_path=":memory:",
        max_messages=0,
        hostname="poubelmail.test",
    )
    with Server(config):
        url = f"http://127.0.0.1:{config.web_port}"
        yield PoubelmailServerInfo(
            url=url,
            smtp_host="127.0.0.1",
            smtp_port=config.smtp_port,
            client=PoubelmailClient(url),
        )


@pytest.fixture
def poubelmail_client(poubelmail_server: PoubelmailServerInfo) -> PoubelmailClient:
    """A client connected to the poubelmail server."""
    return poubelmail_server.client


@pytest.fixture
def poubelmail_box(poubelmail_client: PoubelmailClient) -> Iterator[Mailbox]:
    """A unique mailbox for the test, emptied afterwards."""
    box = Mailbox(poubelmail_client, f"test-{uuid.uuid4().hex[:12]}")
    yield box
    # The server may already be gone during teardown.
    with contextlib.suppress(Exception):
        box.clear()
