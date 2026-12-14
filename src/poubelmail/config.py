"""Server configuration and shared constants."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

DEFAULT_HOST = "127.0.0.1"
DEFAULT_SMTP_PORT = 9025
DEFAULT_WEB_PORT = 9080
DEFAULT_DB_PATH = "poubelmail.db"
DEFAULT_RETENTION_DAYS = 30.0
DEFAULT_MAX_MESSAGES = 200
DEFAULT_MAX_SIZE = 100 * 1024  # 100 KiB
DEFAULT_LOG_BUFFER = 2000  # log entries kept in memory for the web UI

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([kmg]?)(?:i?b)?\s*$", re.IGNORECASE)
_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def parse_size(value: int | float | str) -> int:
    """Convert a size such as ``100k``, ``1.5M`` or ``2048`` into a number of bytes.

    Units are powers of 1024. Raises ``ValueError`` for invalid or non-positive sizes.
    """
    if isinstance(value, bool):
        raise ValueError(f"invalid size: {value!r}")
    if isinstance(value, int | float):
        size = int(value)
    else:
        match = _SIZE_RE.match(str(value))
        if not match:
            raise ValueError(f"invalid size: {value!r} (examples: 100k, 1M, 2048)")
        size = int(float(match.group(1)) * _UNITS[match.group(2).lower()])
    if size <= 0:
        raise ValueError(f"size must be positive: {value!r}")
    return size


@dataclass
class ServerConfig:
    """All the settings of a poubelmail server."""

    host: str = DEFAULT_HOST
    smtp_port: int = DEFAULT_SMTP_PORT
    web_port: int = DEFAULT_WEB_PORT
    db_path: str = DEFAULT_DB_PATH
    #: Messages older than this are deleted (0 disables the age limit).
    retention_days: float = DEFAULT_RETENTION_DAYS
    #: Maximum number of stored messages; the oldest are deleted first (0 = unlimited).
    max_messages: int = DEFAULT_MAX_MESSAGES
    #: Maximum accepted message size in bytes (advertised through the SMTP SIZE extension).
    max_size: int = DEFAULT_MAX_SIZE
    #: Host name used in the SMTP banner and in the Received header.
    hostname: str | None = None
    #: Credentials created at startup (username -> password).
    auth_users: dict[str, str] = field(default_factory=dict)
    #: Number of log entries kept in memory (shown in the web UI, ``/api/logs``).
    log_buffer: int = DEFAULT_LOG_BUFFER
    #: Optional TLS certificate and key; enables the STARTTLS extension.
    tls_cert: str | None = None
    tls_key: str | None = None
    #: Modules imported at startup that register quality checks and provider profiles.
    quality_plugins: tuple[str, ...] = ()
    #: Run the DNS-based quality checks (SPF, DMARC, DKIM keys, MX, PTR) by default.
    quality_dns: bool = False
    #: Outgoing mail of the ``reply`` option of the mailboxes: relay ``host[:port]`` (``None``:
    #: direct delivery to the MX of the recipient, needs dnspython).
    reply_relay: str | None = None
    #: Sender address of the replies (default: ``poubelmail@<hostname>``).
    reply_from: str | None = None
    reply_user: str | None = None
    reply_password: str | None = None
    #: Encryption of the connection to the relay: ``none``, ``starttls`` or ``ssl``.
    reply_security: str = "starttls"
    #: Also answer messages marked ``Auto-Submitted`` (other than ``auto-replied``, which is
    #: always skipped so that two servers can never answer each other in a loop).
    reply_ignore_auto_submitted: bool = False
    #: Languages of the spell check of the quality analysis (empty: the environment, then fr,en,de).
    spell_languages: tuple[str, ...] = ()

    @property
    def auth_port(self) -> int:
        """Port of the SMTP server that requires authentication (the main port never does)."""
        return self.smtp_port + 1

    @property
    def noconnect_port(self) -> int:
        """Port whose connections are refused in the greeting (``SMTPConnectError``)."""
        return self.smtp_port + 2

    @property
    def heloerror_port(self) -> int:
        """Port whose ``EHLO`` and ``HELO`` are refused (``SMTPHeloError``)."""
        return self.smtp_port + 3
