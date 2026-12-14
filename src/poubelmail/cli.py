"""Command line interface (click)."""

from __future__ import annotations

import logging
import signal
import threading

import click

from poubelmail import __version__
from poubelmail.config import (
    DEFAULT_DB_PATH,
    DEFAULT_HOST,
    DEFAULT_LOG_BUFFER,
    DEFAULT_MAX_MESSAGES,
    DEFAULT_MAX_SIZE,
    DEFAULT_RETENTION_DAYS,
    DEFAULT_SMTP_PORT,
    DEFAULT_WEB_PORT,
    ServerConfig,
    parse_size,
)
from poubelmail.logbuffer import LogBuffer
from poubelmail.quality import DnsPythonResolver, default_registry, ensure_plugins, spelling
from poubelmail.reply import ReplyService, parse_relay
from poubelmail.smtp import SmtpServer
from poubelmail.storage import Storage
from poubelmail.web import WebServer


class SizeType(click.ParamType):
    """A size such as ``100k``, ``1M`` or a plain number of bytes."""

    name = "size"

    def convert(self, value, param, ctx):
        if isinstance(value, int):
            return value
        try:
            return parse_size(value)
        except ValueError as exc:
            self.fail(str(exc), param, ctx)


class AuthType(click.ParamType):
    """Credentials written as ``user:password``."""

    name = "user:password"

    def convert(self, value, param, ctx):
        if isinstance(value, tuple):
            return value
        user, sep, password = str(value).partition(":")
        if not sep or not user or not password:
            self.fail("expected the form user:password", param, ctx)
        return user, password


SIZE = SizeType()
AUTH = AuthType()


#: Loggers whose records are kept in the log buffer: poubelmail's own and aiosmtpd's, which logs
#: the connections, the commands received and (at debug level) the replies sent.
CAPTURED_LOGGERS = ("poubelmail", "mail.log")


def configure_console_logging(level_name: str) -> None:
    """Send the logs to the console at the given level."""
    level = logging.getLevelName(level_name.upper())
    handler = logging.StreamHandler()
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(level)
    if level > logging.DEBUG:
        # The web UI polls the API: do not log every request of that polling.
        logging.getLogger("werkzeug").setLevel(logging.WARNING)


class Server:
    """The whole poubelmail server: storage + SMTP listener + web/API listener."""

    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        # Fail early (before any port is opened) when a quality plugin or dnspython is missing.
        ensure_plugins()
        default_registry.load_modules(config.quality_plugins)
        if config.quality_dns:
            DnsPythonResolver()
        spelling.configure(config.spell_languages or None)
        self.logs = LogBuffer(config.log_buffer, config.retention_days)
        self.storage = Storage(
            config.db_path,
            retention_days=config.retention_days,
            max_messages=config.max_messages,
        )
        for username, password in config.auth_users.items():
            self.storage.set_auth(username, password)
        self.replies = ReplyService(self.storage, config)
        self.smtp = SmtpServer(self.storage, config, self.replies)
        self.web = WebServer(self.storage, config, self.logs, self.replies)

    def start(self) -> None:
        self._capture_logs()
        self.storage.purge()
        self.logs.purge_expired()
        self.web.start()
        try:
            self.smtp.start()
        except Exception:
            self.web.stop()
            self._release_logs()
            raise

    def stop(self) -> None:
        self.smtp.stop()
        self.web.stop()
        self._release_logs()
        self.storage.close()

    def _capture_logs(self) -> None:
        for name in CAPTURED_LOGGERS:
            logger = logging.getLogger(name)
            logger.setLevel(logging.DEBUG)  # the buffer keeps everything, readers filter
            logger.addHandler(self.logs)

    def _release_logs(self) -> None:
        for name in CAPTURED_LOGGERS:
            logging.getLogger(name).removeHandler(self.logs)

    def __enter__(self) -> Server:
        self.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self.stop()


@click.command(context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100})
@click.option(
    "--host",
    default=DEFAULT_HOST,
    show_default=True,
    envvar="POUBELMAIL_HOST",
    help="Address to listen on (use 0.0.0.0 to accept remote connections).",
)
@click.option(
    "--smtp-port",
    default=DEFAULT_SMTP_PORT,
    show_default=True,
    type=click.IntRange(0, 65535),
    envvar="POUBELMAIL_SMTP_PORT",
    help="SMTP listening port.",
)
@click.option(
    "--web-port",
    default=DEFAULT_WEB_PORT,
    show_default=True,
    type=click.IntRange(0, 65535),
    envvar="POUBELMAIL_WEB_PORT",
    help="Web UI and REST API listening port.",
)
@click.option(
    "--db",
    "db_path",
    default=DEFAULT_DB_PATH,
    show_default=True,
    envvar="POUBELMAIL_DB",
    help="Path of the SQLite database.",
)
@click.option(
    "--retention-days",
    default=DEFAULT_RETENTION_DAYS,
    show_default=True,
    type=click.FloatRange(min=0),
    envvar="POUBELMAIL_RETENTION_DAYS",
    help="Delete messages and log entries older than this many days (0 = keep forever).",
)
@click.option(
    "--max-messages",
    default=DEFAULT_MAX_MESSAGES,
    show_default=True,
    type=click.IntRange(min=0),
    envvar="POUBELMAIL_MAX_MESSAGES",
    help="Maximum number of stored messages (0 = unlimited).",
)
@click.option(
    "--max-size",
    default=str(DEFAULT_MAX_SIZE),
    show_default=True,
    type=SIZE,
    envvar="POUBELMAIL_MAX_SIZE",
    help="Default maximum message size, e.g. 100k or 1M (can be overridden per user with the API).",
)
@click.option(
    "--hostname",
    default=None,
    envvar="POUBELMAIL_HOSTNAME",
    help="Host name announced in the SMTP banner (default: the machine name).",
)
@click.option(
    "--auth-required/--no-auth-required",
    default=False,
    show_default=True,
    envvar="POUBELMAIL_AUTH_REQUIRED",
    hidden=True,
    help="Obsolete and ignored: the main SMTP port never requires authentication; "
    "SMTP port + 1 always does.",
)
@click.option(
    "--auth",
    "auth_users",
    multiple=True,
    type=AUTH,
    envvar="POUBELMAIL_AUTH",
    show_envvar=True,
    help="Credentials of the authenticated SMTP port (SMTP port + 1) as user:password "
    "(repeatable; in the env var, space separated). More can be created with /api/auths.",
)
@click.option(
    "--tls-cert",
    type=click.Path(exists=True, dir_okay=False),
    envvar="POUBELMAIL_TLS_CERT",
    help="TLS certificate (PEM); enables STARTTLS together with --tls-key.",
)
@click.option(
    "--tls-key",
    type=click.Path(exists=True, dir_okay=False),
    envvar="POUBELMAIL_TLS_KEY",
    help="TLS private key (PEM).",
)
@click.option(
    "--log-level",
    default="info",
    show_default=True,
    envvar="POUBELMAIL_LOG_LEVEL",
    type=click.Choice(["debug", "info", "warning", "error"], case_sensitive=False),
    help="Logging verbosity.",
)
@click.option(
    "--log-buffer",
    default=DEFAULT_LOG_BUFFER,
    show_default=True,
    type=click.IntRange(min=1),
    envvar="POUBELMAIL_LOG_BUFFER",
    help="Number of log entries kept in memory for the web UI (the logs page).",
)
@click.option(
    "--quality-plugin",
    "quality_plugins",
    multiple=True,
    envvar="POUBELMAIL_QUALITY_PLUGINS",
    show_envvar=True,
    help="Python module registering quality checks or provider profiles "
    "(repeatable; in the env var, space separated).",
)
@click.option(
    "--quality-dns/--no-quality-dns",
    default=False,
    show_default=True,
    envvar="POUBELMAIL_QUALITY_DNS",
    help="Run the DNS-based quality checks (SPF, DMARC, DKIM keys, MX, PTR) by default; "
    "needs 'pip install poubelmail[quality-dns]'.",
)
@click.option(
    "--spell-languages",
    default=",".join(spelling.DEFAULT_LANGUAGES),
    show_default=True,
    envvar="POUBELMAIL_SPELL_LANGUAGES",
    show_envvar=True,
    help="Languages of the spell check of the quality analysis, comma or space separated "
    "(language codes of pyspellchecker: fr, en, de, es, it, nl, pt...); the language of each "
    "message is detected. The Docker image ships the dictionaries of its SPELL_LANGUAGES "
    "build argument.",
)
@click.option(
    "--reply-relay",
    envvar="POUBELMAIL_REPLY_RELAY",
    show_envvar=True,
    help="SMTP relay (host[:port]) that sends the PDF replies of the mailboxes with the "
    "'reply' option. Default port: 587 (starttls), 465 (ssl) or 25 (none). Without a relay the "
    "replies go straight to the MX of the sender (needs dnspython).",
)
@click.option(
    "--reply-from",
    envvar="POUBELMAIL_REPLY_FROM",
    show_envvar=True,
    help="Sender address of the PDF replies (default: poubelmail@<hostname>).",
)
@click.option(
    "--reply-user",
    envvar="POUBELMAIL_REPLY_USER",
    help="Login of the relay (--reply-relay).",
)
@click.option(
    "--reply-password",
    envvar="POUBELMAIL_REPLY_PASSWORD",
    help="Password of the relay (--reply-relay).",
)
@click.option(
    "--reply-security",
    type=click.Choice(["none", "starttls", "ssl"], case_sensitive=False),
    default="starttls",
    show_default=True,
    envvar="POUBELMAIL_REPLY_SECURITY",
    help="Encryption towards the relay: starttls (used when the relay offers it), ssl "
    "(implicit TLS) or none.",
)
@click.option(
    "--reply-ignore-auto-submitted/--no-reply-ignore-auto-submitted",
    default=False,
    show_default=True,
    envvar="POUBELMAIL_REPLY_IGNORE_AUTO_SUBMITTED",
    help="Also send the PDF reply to messages marked 'Auto-Submitted' (auto-generated...). "
    "'auto-replied' messages are still never answered, so replies cannot loop.",
)
@click.version_option(__version__, prog_name="poubelmail")
def cli(
    host,
    smtp_port,
    web_port,
    db_path,
    retention_days,
    max_messages,
    max_size,
    hostname,
    auth_required,
    auth_users,
    tls_cert,
    tls_key,
    log_level,
    log_buffer,
    quality_plugins,
    quality_dns,
    spell_languages,
    reply_relay,
    reply_from,
    reply_user,
    reply_password,
    reply_security,
    reply_ignore_auto_submitted,
) -> None:
    """Run poubelmail: a local disposable mailbox server for testing email sending.

    \b
    Any recipient address is accepted and stored in the mailbox named after its
    local part (the domain is ignored). Special mailboxes simulate failures:
      notexist*   rejected: user unknown (550)
      boxfull*    rejected: mailbox full (552)
      errorXXX*   rejected with the SMTP error XXX (e.g. error451)
    Other special mailboxes make the connection fail:
      disconnect* the connection is dropped without a reply (SMTPServerDisconnected)
      dataerror*  the message is refused after DATA, 554 or dataerrorXXX (SMTPDataError)
    The quality mailbox analyses the message for deliverability (spam score out of 100,
    problems and recommendations per provider: gmail, icloud, outlook, yahoo...): see
    /api/boxes/quality/id/<id>/quality.
    A mailbox with the 'reply' option answers each message it receives, to its sender, with
    a PDF of the message (see --reply-relay).
    SMTP port + 1 is a second server that requires authentication (AUTH PLAIN/LOGIN) with the
    credentials of --auth and /api/auths; it refuses every connection while none is defined.
    The main SMTP port never requires authentication.
    Two more ports simulate the failures that come before any recipient:
      SMTP port + 2   refuses the connection with 421 (SMTPConnectError)
      SMTP port + 3   refuses EHLO and HELO with 550 (SMTPHeloError)
    The envelope of a rejected message is stored in the sender's mailbox.
    Invalid addresses (such as <alice> or <a..b@x.org>) are refused with 501.
    """
    configure_console_logging(log_level)
    if bool(tls_cert) != bool(tls_key):
        raise click.UsageError("--tls-cert and --tls-key must be used together")
    config = ServerConfig(
        host=host,
        smtp_port=smtp_port,
        web_port=web_port,
        db_path=db_path,
        retention_days=retention_days,
        max_messages=max_messages,
        max_size=max_size,
        hostname=hostname,
        auth_users=dict(auth_users),
        log_buffer=log_buffer,
        tls_cert=tls_cert,
        tls_key=tls_key,
        quality_plugins=tuple(p for item in quality_plugins for p in item.split()),
        quality_dns=quality_dns,
        spell_languages=spelling.parse_languages(spell_languages),
        reply_relay=reply_relay,
        reply_from=reply_from,
        reply_user=reply_user,
        reply_password=reply_password,
        reply_security=reply_security.lower(),
        reply_ignore_auto_submitted=reply_ignore_auto_submitted,
    )
    try:
        spelling.configure(config.spell_languages or None)
    except ValueError as exc:
        raise click.UsageError(f"--spell-languages: {exc}") from exc
    if reply_relay:
        try:
            parse_relay(reply_relay, config.reply_security)
        except ValueError as exc:
            raise click.UsageError(f"--reply-relay: {exc}") from exc
    if auth_required:
        click.echo(
            "warning: --auth-required is obsolete and ignored: the main SMTP port never requires "
            f"authentication, port {config.auth_port} always does",
            err=True,
        )

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    try:
        server = Server(config)
        server.start()
    except (OSError, ImportError, RuntimeError) as exc:
        raise click.ClickException(f"cannot start the server: {exc}") from exc
    failures = ", ".join(f"{name} {port}" for name, port in server.smtp.failure_ports.items())
    click.echo(
        f"poubelmail {__version__}: SMTP {host}:{smtp_port} | "
        + (f"SMTP auth {host}:{config.auth_port} | " if server.smtp.auth_running else "")
        + f"web http://{host}:{web_port} | db {db_path}"
        + (f" | failure ports: {failures}" if failures else "")
    )
    try:
        stop.wait()
    finally:
        click.echo("shutting down...")
        server.stop()


if __name__ == "__main__":  # pragma: no cover
    cli()
