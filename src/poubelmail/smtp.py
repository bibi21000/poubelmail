"""SMTP server built on aiosmtpd.

Behaviour of the special mailboxes (matched on the local part, case-insensitive):

* ``notexist*``  -> ``550 5.1.1`` unknown user
* ``boxfull*``   -> ``552 5.2.2`` mailbox full
* ``errorXXX*``  -> the SMTP error ``XXX`` (400-599), e.g. ``error451`` -> ``451``

* ``quality``     -> the message is accepted and analysed for deliverability (spam score, list of
  problems and recommendations per provider); the ``250`` reply carries the score and the report
  is served by the API (``/api/quality/id/<id>``, ``/api/boxes/<box>/id/<id>/quality``)

Mailboxes that make the *connection or the transaction* fail, to test how a client copes:

* ``disconnect*`` -> the connection is dropped at ``RCPT TO`` without any reply
  (``smtplib.SMTPServerDisconnected``)
* ``dataerror*``  -> the message is refused after ``DATA`` (``554`` by default,
  ``dataerror451`` -> ``451``): ``smtplib.SMTPDataError``

The failures of the greeting and of ``EHLO`` happen before the client names any recipient, so
they have their own listeners, on the SMTP port + 2 and + 3:

* port + 2 (``noconnect``): ``421`` instead of the ``220`` greeting, then the connection is
  closed: ``smtplib.SMTPConnectError``
* port + 3 (``heloerror``): the greeting is fine, ``EHLO`` and ``HELO`` are refused with
  ``550``: ``smtplib.SMTPHeloError``

The main SMTP port never asks for authentication. The SMTP port + 1 is the same server with a
mandatory ``AUTH`` (``PLAIN`` or ``LOGIN``) checked against the credentials of ``--auth`` and
``/api/auths``; while no credential exists it refuses every connection with ``421``.

Every rejected recipient is recorded as an envelope in the *sender's* mailbox, so the
rejection can be checked through the API, and every simulated failure is written to the logs.
"""

from __future__ import annotations

import logging
import re
import socket
import ssl
import time
import warnings
from dataclasses import dataclass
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
from poubelmail.quality import analyze
from poubelmail.quality.special import is_quality_box, settings_for_box
from poubelmail.reply import ReplyService
from poubelmail.storage import STAGE_DATA, STAGE_DISCONNECT, STAGE_RCPT, Storage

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


_DATAERROR_RE = re.compile(r"^dataerror(?:([45]\d\d))?")
DEFAULT_DATAERROR_CODE = 554

#: Replies of the ``noconnect`` and ``heloerror`` listeners.
NOCONNECT_REPLY = "421 4.3.2 Service not available (simulated noconnect)"
HELOERROR_REPLY = "550 5.7.1 Helo command rejected (simulated heloerror)"
#: Reply of the authenticated listener while no credential is defined.
NOAUTH_REPLY = "421 4.3.2 No SMTP credential is defined: connection refused"


@dataclass(frozen=True)
class Fault:
    """A failure simulated by the name of a mailbox."""

    kind: str  # "disconnect" or "dataerror"
    code: int  # SMTP code of the failure (0 for ``disconnect``: there is no reply)

    @property
    def data_reply(self) -> str:
        """Reply to the end of the ``DATA`` phase (``dataerror``)."""
        return (
            f"{self.code} {self.code // 100}.6.0 Transaction failed: message refused "
            f"(simulated dataerror)"
        )


def special_fault(box: str) -> Fault | None:
    """Return the failure simulated by ``box``, if its name starts with a keyword.

    ``dataerror`` may be followed by an SMTP code from 400 to 599 (``dataerror451``).
    """
    if box.startswith("disconnect"):
        return Fault("disconnect", 0)
    match = _DATAERROR_RE.match(box)
    if match:
        return Fault("dataerror", int(match.group(1) or DEFAULT_DATAERROR_CODE))
    return None


def _is_dataerror(box: str) -> bool:
    fault = special_fault(box)
    return fault is not None and fault.kind == "dataerror"


def declared_size(mail_options: list[str]) -> int | None:
    """Return the value of the ``SIZE=`` MAIL FROM parameter, if any."""
    for option in mail_options:
        match = _SIZE_OPTION_RE.match(option.upper())
        if match:
            return int(match.group(1))
    return None


class PoubelHandler:
    """aiosmtpd handler storing the accepted messages in a :class:`Storage`."""

    def __init__(
        self, storage: Storage, config: ServerConfig, replies: ReplyService | None = None
    ) -> None:
        self.storage = storage
        self.config = config
        self.hostname = config.hostname or socket.getfqdn() or "localhost"
        #: Sends the PDF replies of the mailboxes that have the ``reply`` option.
        self.replies = replies or ReplyService(storage, config, self.hostname)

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

    def has_auth(self) -> bool:
        """Whether at least one SMTP credential is defined."""
        return bool(self.storage.list_auths())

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
        fault = special_fault(box)
        if fault is not None and fault.kind == "disconnect":
            return self._simulate_disconnect(server, session, sender, address)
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

        # A ``dataerror*`` recipient makes the whole transaction fail (SMTP has a single reply
        # for the message), so nobody receives it. The sender's box keeps a record.
        broken = [(rcpt, box) for box, rcpt in boxes.items() if _is_dataerror(box)]
        if broken:
            fault = special_fault(broken[0][1])
            assert fault is not None
            reply = fault.data_reply
            for rcpt, _box in broken:
                self._record_rejection(sender, rcpt, fault.code, reply, stage=STAGE_DATA)
            log.warning(
                "simulated dataerror: message from <%s> refused after DATA with %s "
                "(%d recipient(s) did not receive it)",
                sender,
                reply,
                len(boxes),
            )
            return reply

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
        quality_note = ""
        for box, rcpt in boxes.items():
            message_id = self.storage.add_message(
                box=box,
                mail_from=sender,
                rcpt_to=rcpt,
                rcpt_tos=list(envelope.rcpt_tos),
                raw=header + content,
            )
            first_id = first_id or message_id
            if self.storage.get_user_reply(box):
                self.replies.submit(box, message_id)
            if not quality_note and is_quality_box(box):
                quality_note = self._quality_note(
                    box, message_id, sender, envelope, header + content
                )
        log.info("stored message from <%s> for %s", sender, ", ".join(boxes) or "-")
        return f"250 2.0.0 OK: queued as {first_id}{quality_note}"

    # ---------------------------------------------------------------- quality

    def _quality_note(self, box, message_id, sender, envelope, raw) -> str:
        """Analyse a message sent to a ``quality`` mailbox; the result goes in the reply."""
        try:
            settings = settings_for_box(box, self.storage.get_user_quality(box))
            report = analyze(
                raw,
                mail_from=sender,
                rcpt_tos=list(envelope.rcpt_tos),
                mail_type=settings.mail_type or "auto",
                providers=settings.providers or None,
                settings=settings,
            )
        except Exception:  # the analysis must never make the delivery fail
            log.exception("quality analysis of message %s failed", message_id)
            return ""
        counts = report.overall.counts
        log.info(
            "quality of message %s in %s: %d/100 (%s), %d critical, %d major, %d minor",
            message_id,
            box,
            report.score,
            report.grade,
            counts["critical"],
            counts["major"],
            counts["minor"],
        )
        return (
            f"; quality {report.score}/100 ({report.grade}): {counts['critical']} critical, "
            f"{counts['major']} major, {counts['minor']} minor"
        )

    # ---------------------------------------------------------------- helpers

    def _record_rejection(
        self,
        sender: str,
        rcpt: str,
        code: int | None,
        reply: str,
        stage: str = STAGE_RCPT,
    ) -> None:
        box = box_name(sender) if sender else NULL_SENDER_BOX
        self.storage.add_rejection(
            sender=sender, box=box, rcpt_to=rcpt, code=code, reply=reply, stage=stage
        )
        log.info("rejected <%s> from <%s>: %s", rcpt, sender, reply)

    def _simulate_disconnect(self, server, session, sender: str, address: str) -> str:
        """Apply a ``disconnect*`` recipient: drop the connection without any reply."""
        host = session.peer[0] if session.peer else "unknown"
        reply = "connection closed without a reply (simulated disconnect)"
        self._record_rejection(sender, address, None, reply, stage=STAGE_DISCONNECT)
        log.warning(
            "simulated disconnect: <%s> asked for it, dropping the connection from %s "
            "without a reply",
            address,
            host,
        )
        server.drop_connection()
        return reply  # never sent: the connection is already gone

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

    #: Reply that replaces the ``220`` greeting, then the connection is closed (``noconnect``).
    greeting_refusal: str | None = None
    #: Reply to every ``EHLO`` and ``HELO`` (``heloerror``).
    helo_refusal: str | None = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._dropped = False

    # ------------------------------------------------------------ simulated failures

    def _peer_host(self) -> str:
        peer = self.session.peer if self.session else None
        return str(peer[0]) if peer else "unknown"

    async def _handle_client(self) -> None:
        if self.greeting_refusal is not None:
            log.warning("simulated noconnect: refusing the connection from %s", self._peer_host())
            await self.push(self.greeting_refusal)
            self._close_connection()
            return
        await super()._handle_client()

    async def push(self, status) -> None:
        if not self._dropped:
            await super().push(status)

    def drop_connection(self) -> None:
        """Close the connection now; the reply being prepared is never sent."""
        self._dropped = True
        self._close_connection()

    def _close_connection(self) -> None:
        if self._handler_coroutine is not None and not self._handler_coroutine.done():
            self._handler_coroutine.cancel()
        if self.transport is not None:
            self.transport.close()

    async def _refuse_helo(self, command: str) -> bool:
        """Refuse ``EHLO`` / ``HELO`` on the ``heloerror`` listener."""
        if self.helo_refusal is None:
            return False
        log.warning("simulated heloerror: refusing %s from %s", command, self._peer_host())
        await self.push(self.helo_refusal)
        return True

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
        if hostname and await self._refuse_helo("HELO"):
            return
        await super().smtp_HELO(hostname)

    @syntax("EHLO hostname")
    async def smtp_EHLO(self, hostname: str) -> None:
        if hostname and not await self._helo_is_valid("EHLO", hostname):
            return
        if hostname and await self._refuse_helo("EHLO"):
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

    def __init__(
        self, handler: PoubelHandler, smtp_class: type[PoubelSMTP] = PoubelSMTP, **kwargs
    ) -> None:
        super().__init__(handler, **kwargs)
        self._poubel_handler = handler
        self._smtp_class = smtp_class

    def factory(self) -> SMTP:
        self.SMTP_kwargs["data_size_limit"] = self._poubel_handler.size_ceiling()
        return self._smtp_class(self.handler, **self.SMTP_kwargs)


class NoConnectSMTP(PoubelSMTP):
    """Session of the ``noconnect`` listener: ``421`` instead of the greeting, then closed."""

    greeting_refusal = NOCONNECT_REPLY


class AuthSMTP(PoubelSMTP):
    """Session of the authenticated listener: refused while no credential is defined."""

    async def _handle_client(self) -> None:
        if not self.event_handler.has_auth():
            log.warning(
                "authenticated port: no credential is defined, refusing %s", self._peer_host()
            )
            await self.push(NOAUTH_REPLY)
            self._close_connection()
            return
        await super()._handle_client()


class HeloErrorSMTP(PoubelSMTP):
    """Session of the ``heloerror`` listener: the greeting is fine, ``EHLO``/``HELO`` fail."""

    helo_refusal = HELOERROR_REPLY


class SmtpServer:
    """Start and stop the SMTP listeners in background threads.

    The main port accepts anonymous clients. ``smtp_port + 1`` runs the same server with a
    mandatory authentication (and refuses every connection while no credential exists). Two
    more listeners simulate the failures that happen before the client names a recipient:
    ``smtp_port + 2`` refuses the connection (``noconnect``) and ``smtp_port + 3`` refuses
    ``EHLO`` and ``HELO`` (``heloerror``). When one of these ports is not available, the main
    server still starts and a warning says what is disabled.
    """

    def __init__(
        self, storage: Storage, config: ServerConfig, replies: ReplyService | None = None
    ) -> None:
        self.config = config
        self.handler = PoubelHandler(storage, config, replies)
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
            tls_context=tls_context,
            require_starttls=False,
            enable_SMTPUTF8=True,
            data_size_limit=config.max_size,
            ready_timeout=10,
        )
        self._auth_controller = _PoubelController(
            self.handler,
            AuthSMTP,
            hostname=config.host,
            port=config.auth_port,
            server_hostname=self.handler.hostname,
            ident=f"poubelmail ESMTP {self.handler.hostname}",
            authenticator=self.handler.authenticate,
            auth_required=True,
            auth_require_tls=False,
            tls_context=tls_context,
            require_starttls=False,
            enable_SMTPUTF8=True,
            data_size_limit=config.max_size,
            ready_timeout=10,
        )
        #: Whether the authenticated listener (``smtp_port + 1``) is running.
        self.auth_running = False
        self._failure_controllers: list[tuple[str, int, _PoubelController]] = []
        for name, port, smtp_class in (
            ("noconnect", config.noconnect_port, NoConnectSMTP),
            ("heloerror", config.heloerror_port, HeloErrorSMTP),
        ):
            controller = _PoubelController(
                self.handler,
                smtp_class,
                hostname=config.host,
                port=port,
                server_hostname=self.handler.hostname,
                ident=f"poubelmail ESMTP {self.handler.hostname}",
                enable_SMTPUTF8=True,
                data_size_limit=config.max_size,
                ready_timeout=10,
            )
            self._failure_controllers.append((name, port, controller))
        #: Ports of the failure listeners that are running (``name -> port``).
        self.failure_ports: dict[str, int] = {}

    def start(self) -> None:
        self._controller.start()
        log.info("SMTP listening on %s:%s", self.config.host, self.config.smtp_port)
        port = self.config.auth_port
        if not 0 < port < 65536:
            log.warning("the authenticated SMTP port is disabled: port %s is not valid", port)
        else:
            try:
                self._auth_controller.start()
            except Exception as exc:  # the port is busy, or not allowed: not fatal
                log.warning(
                    "the authenticated SMTP port is disabled: cannot listen on %s:%s (%s)",
                    self.config.host,
                    port,
                    exc,
                )
            else:
                self.auth_running = True
                log.info("SMTP with authentication listening on %s:%s", self.config.host, port)
        for name, port, controller in self._failure_controllers:
            if not 0 < port < 65536:
                log.warning("the %s simulation is disabled: port %s is not valid", name, port)
                continue
            try:
                controller.start()
            except Exception as exc:  # the port is busy, or not allowed: not fatal
                log.warning(
                    "the %s simulation is disabled: cannot listen on %s:%s (%s)",
                    name,
                    self.config.host,
                    port,
                    exc,
                )
                continue
            self.failure_ports[name] = port
            log.info("SMTP %s simulation listening on %s:%s", name, self.config.host, port)

    def stop(self) -> None:
        if self.auth_running:
            self._auth_controller.stop(no_assert=True)
        for name, _port, controller in self._failure_controllers:
            if name in self.failure_ports:
                controller.stop(no_assert=True)
        self._controller.stop(no_assert=True)
        self.handler.replies.stop()
