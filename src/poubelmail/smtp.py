"""SMTP server built on aiosmtpd.

Behaviour of the special mailboxes (matched on the local part, case-insensitive):

* ``notexist*``  -> ``550 5.1.1`` unknown user
* ``boxfull*``   -> ``552 5.2.2`` mailbox full
* ``errorXXX*``  -> the SMTP error ``XXX`` (400-599), e.g. ``error451`` -> ``451``

Every rejected recipient is recorded as an envelope in the *sender's* mailbox, so the
rejection of the ``RCPT TO`` command can be checked through the API.
"""

from __future__ import annotations

import logging
import re
import socket
import ssl
import time
import warnings
from email.utils import formatdate

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import SMTP, AuthResult, LoginPassword, syntax

from poubelmail.address import (
    AddressSyntaxError,
    ParameterSyntaxError,
    SyntaxProblem,
    check_helo_argument,
    check_mail_from,
    check_rcpt_to,
)
from poubelmail.config import ServerConfig
from poubelmail.mailparse import NULL_SENDER_BOX, box_name
from poubelmail.storage import Storage

log = logging.getLogger("poubelmail.smtp")

# poubelmail is a local testing tool: plain-text AUTH without TLS is deliberate.
warnings.filterwarnings("ignore", message="Requiring AUTH while not requiring TLS")

NULL_SENDER = "<>"
_ERROR_RE = re.compile(r"^error(\d{3})")
_SIZE_OPTION_RE = re.compile(r"^SIZE=(\d+)$")


def special_rejection(box: str, address: str) -> tuple[int, str] | None:
    """Return ``(code, full SMTP reply)`` when ``box`` is a special rejecting mailbox."""
    if box.startswith("notexist"):
        return 550, f"550 5.1.1 <{address}>: Recipient address rejected: User unknown"
    if box.startswith("boxfull"):
        return 552, f"552 5.2.2 <{address}>: Mailbox full"
    match = _ERROR_RE.match(box)
    if match:
        code = int(match.group(1))
        if 400 <= code <= 599:
            enhanced = f"{code // 100}.0.0"
            return code, f"{code} {enhanced} <{address}>: Simulated error {code}"
    return None


def declared_size(mail_options: list[str]) -> int | None:
    """Return the value of the ``SIZE=`` MAIL FROM parameter, if any."""
    for option in mail_options:
        match = _SIZE_OPTION_RE.match(option.upper())
        if match:
            return int(match.group(1))
    return None


class PoubelHandler:
    """aiosmtpd handler storing the accepted messages in a :class:`Storage`."""

    def __init__(self, storage: Storage, config: ServerConfig) -> None:
        self.storage = storage
        self.config = config
        self.hostname = config.hostname or socket.getfqdn() or "localhost"

    # ---------------------------------------------------------------- limits

    def box_limit(self, box: str) -> int:
        """Maximum message size accepted for a mailbox."""
        limit = self.storage.get_user_max_size(box)
        return limit if limit is not None else self.config.max_size

    def size_ceiling(self) -> int:
        """Hard limit enforced while receiving DATA: the largest limit of any mailbox."""
        limits = [self.config.max_size]
        limits.extend(int(user["max_size"]) for user in self.storage.list_users())  # type: ignore[call-overload]
        return max(limits)

    # ---------------------------------------------------------------- authentication

    def authenticate(self, server, session, envelope, mechanism, auth_data) -> AuthResult:
        """aiosmtpd authenticator callback (PLAIN and LOGIN)."""
        if not isinstance(auth_data, LoginPassword):
            return AuthResult(success=False, handled=False)
        username = auth_data.login.decode("utf-8", "replace")
        password = auth_data.password.decode("utf-8", "replace")
        if self.storage.check_auth(username, password):
            log.info("authenticated %s", username)
            return AuthResult(success=True, auth_data=username)
        log.info("authentication failed for %s", username)
        return AuthResult(success=False, handled=False)

    # ---------------------------------------------------------------- SMTP hooks

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if address.strip() in ("", NULL_SENDER):
            # The null path is only valid as a reverse-path (RFC 5321, section 4.5.5).
            return "501 5.1.3 Bad recipient address syntax"
        sender = "" if envelope.mail_from == NULL_SENDER else envelope.mail_from
        box = box_name(address)
        rejection = special_rejection(box, address)
        if rejection is None:
            size = declared_size(envelope.mail_options)
            if size is not None and size > self.box_limit(box):
                rejection = (
                    552,
                    f"552 5.3.4 <{address}>: Message size exceeds the limit of this mailbox",
                )
        if rejection is not None:
            code, reply = rejection
            self._record_rejection(sender, address, code, reply)
            return reply
        envelope.rcpt_tos.append(address)
        envelope.rcpt_options.extend(rcpt_options)
        return "250 2.1.5 OK"

    async def handle_DATA(self, server, session, envelope):
        sender = "" if envelope.mail_from == NULL_SENDER else envelope.mail_from
        content: bytes = envelope.original_content or b""

        # Group the recipients by mailbox: a mailbox receives a single copy.
        boxes: dict[str, str] = {}
        for rcpt in envelope.rcpt_tos:
            boxes.setdefault(box_name(rcpt), rcpt)

        # A message that is too big for any recipient is refused as a whole (SMTP cannot
        # report a per-recipient status after DATA).
        too_big = [(box, rcpt) for box, rcpt in boxes.items() if len(content) > self.box_limit(box)]
        if too_big:
            reply = "552 5.3.4 Message size exceeds the limit of a recipient mailbox"
            for _box, rcpt in too_big:
                self._record_rejection(sender, rcpt, 552, reply)
            return reply

        header = self._trace_headers(session, envelope, sender)
        first_id: int | None = None
        for box, rcpt in boxes.items():
            message_id = self.storage.add_message(
                box=box,
                mail_from=sender,
                rcpt_to=rcpt,
                rcpt_tos=list(envelope.rcpt_tos),
                raw=header + content,
            )
            first_id = first_id or message_id
        log.info("stored message from <%s> for %s", sender, ", ".join(boxes) or "-")
        return f"250 2.0.0 OK: queued as {first_id}"

    # ---------------------------------------------------------------- helpers

    def _record_rejection(self, sender: str, rcpt: str, code: int, reply: str) -> None:
        box = box_name(sender) if sender else NULL_SENDER_BOX
        self.storage.add_rejection(sender=sender, box=box, rcpt_to=rcpt, code=code, reply=reply)
        log.info("rejected <%s> from <%s>: %s", rcpt, sender, reply)

    def _trace_headers(self, session, envelope, sender: str) -> bytes:
        """Return the ``Return-Path`` and ``Received`` headers added at final delivery."""
        peer = session.peer[0] if session.peer else "unknown"
        helo = session.host_name or "unknown"
        protocol = "ESMTP"
        if session.ssl is not None or getattr(session, "tls", False):
            protocol += "S"
        if session.authenticated:
            protocol += "A"
        lines = [
            f"Return-Path: <{sender}>",
            f"Received: from {helo} ([{peer}]) by {self.hostname} with {protocol}; "
            f"{formatdate(time.time(), localtime=False)}",
        ]
        return ("\r\n".join(lines) + "\r\n").encode("ascii", "replace")


class PoubelSMTP(SMTP):
    """SMTP session that refuses the invalid addresses aiosmtpd would accept.

    The checks run only when aiosmtpd would itself reach the syntax checks of the command, so
    the other errors keep their usual replies and priority (``503`` HELO/MAIL first, ``530``
    authentication required).
    """

    def _syntax_checks_apply(self, *, need_mail: bool) -> bool:
        session = self.session
        if session is None or not session.host_name:
            return False
        if self._auth_required and not session.authenticated:
            return False
        return not need_mail or bool(self.envelope and self.envelope.mail_from)

    async def _refuse(self, line: str, reply: str, reason: SyntaxProblem) -> None:
        peer = self.session.peer if self.session else None
        log.warning("%r refused %r: %s", peer, line, reason)
        await self.push(f"{reply}: {reason}")

    @syntax("HELO hostname")
    async def smtp_HELO(self, hostname: str) -> None:
        if hostname and not await self._helo_is_valid("HELO", hostname):
            return
        await super().smtp_HELO(hostname)

    @syntax("EHLO hostname")
    async def smtp_EHLO(self, hostname: str) -> None:
        if hostname and not await self._helo_is_valid("EHLO", hostname):
            return
        await super().smtp_EHLO(hostname)

    async def _helo_is_valid(self, command: str, hostname: str) -> bool:
        try:
            check_helo_argument(hostname)
        except SyntaxProblem as exc:
            await self._refuse(
                f"{command} {hostname}", f"501 5.5.4 Syntax: {command} hostname", exc
            )
            return False
        return True

    @syntax("MAIL FROM: <address>", extended=" [SP <mail-parameters>]")
    async def smtp_MAIL(self, arg: str | None) -> None:
        if (
            arg is not None
            and arg[:5].upper() == "FROM:"
            and self._syntax_checks_apply(need_mail=False)
        ):
            try:
                check_mail_from(arg[5:].strip())
            except ParameterSyntaxError as exc:
                await self._refuse(f"MAIL {arg}", "501 5.5.4 Syntax error in parameters", exc)
                return
            except AddressSyntaxError as exc:
                await self._refuse(f"MAIL {arg}", "501 5.1.7 Bad sender address syntax", exc)
                return
        await super().smtp_MAIL(arg)

    @syntax("RCPT TO: <address>", extended=" [SP <mail-parameters>]")
    async def smtp_RCPT(self, arg: str | None) -> None:
        if (
            arg is not None
            and arg[:3].upper() == "TO:"
            and self._syntax_checks_apply(need_mail=True)
        ):
            try:
                check_rcpt_to(arg[3:].strip(), smtputf8=bool(self.envelope.smtp_utf8))
            except ParameterSyntaxError as exc:
                await self._refuse(f"RCPT {arg}", "501 5.5.4 Syntax error in parameters", exc)
                return
            except AddressSyntaxError as exc:
                await self._refuse(f"RCPT {arg}", "501 5.1.3 Bad recipient address syntax", exc)
                return
        await super().smtp_RCPT(arg)


class _PoubelController(Controller):
    """Controller that applies the current size ceiling to every new connection."""

    def __init__(self, handler: PoubelHandler, **kwargs) -> None:
        super().__init__(handler, **kwargs)
        self._poubel_handler = handler

    def factory(self) -> SMTP:
        self.SMTP_kwargs["data_size_limit"] = self._poubel_handler.size_ceiling()
        return PoubelSMTP(self.handler, **self.SMTP_kwargs)


class SmtpServer:
    """Start and stop the SMTP listener in a background thread."""

    def __init__(self, storage: Storage, config: ServerConfig) -> None:
        self.config = config
        self.handler = PoubelHandler(storage, config)
        tls_context = None
        if config.tls_cert:
            tls_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            tls_context.load_cert_chain(config.tls_cert, config.tls_key)
        self._controller = _PoubelController(
            self.handler,
            hostname=config.host,
            port=config.smtp_port,
            server_hostname=self.handler.hostname,
            ident=f"poubelmail ESMTP {self.handler.hostname}",
            authenticator=self.handler.authenticate,
            auth_required=config.auth_required,
            auth_require_tls=False,
            tls_context=tls_context,
            require_starttls=False,
            enable_SMTPUTF8=True,
            data_size_limit=config.max_size,
            ready_timeout=10,
        )

    def start(self) -> None:
        self._controller.start()
        log.info("SMTP listening on %s:%s", self.config.host, self.config.smtp_port)

    def stop(self) -> None:
        self._controller.stop(no_assert=True)
