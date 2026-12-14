"""The ``reply`` option of a mailbox: answer each received message with a PDF of it.

When a mailbox has the option, every message it receives is answered, in the background, with
an e-mail to the sender (the SMTP envelope sender) that carries the PDF export of the message
(headers, bodies, raw source, attachments and the quality reports of every provider).

The reply leaves through the relay given by ``--reply-relay`` or, without relay, is delivered
directly to the MX of the sender's domain (needs dnspython). It is marked ``Auto-Submitted:
auto-replied`` and automatic messages are never answered, so two servers cannot loop.
"""

from __future__ import annotations

import logging
import queue
import re
import smtplib
import socket
import ssl
import threading
import time
from collections import deque
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr

from poubelmail import pdfexport
from poubelmail.config import ServerConfig
from poubelmail.mailparse import ParsedMessage, parse_message
from poubelmail.quality import DnsPythonResolver, Severity, analyze
from poubelmail.quality.special import settings_for_box
from poubelmail.storage import Storage, StoredMessage, iso

log = logging.getLogger("poubelmail.reply")

SECURITY_MODES = ("none", "starttls", "ssl")
DEFAULT_PORTS = {"none": 25, "starttls": 587, "ssl": 465}
#: At most this many replies per sender in this many seconds (a sender may be a script).
RATE_LIMIT = (20, 3600.0)
QUEUE_SIZE = 1000
HISTORY_SIZE = 200
TIMEOUT = 30.0
_SYSTEM_SENDERS = {"mailer-daemon", "postmaster"}


class ReplyError(RuntimeError):
    """A reply could not be built or delivered."""


def parse_relay(value: str, security: str = "starttls") -> tuple[str, int]:
    """Split ``host``, ``host:port`` or ``[ipv6]:port``; the default port depends on security."""
    text = value.strip()
    if not text:
        raise ValueError("the relay is empty (expected host[:port])")
    host, port = text, None
    if text.startswith("["):  # [::1]:25
        end = text.find("]")
        if end < 0:
            raise ValueError(f"invalid relay: {value!r}")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"invalid relay: {value!r}")
            port = rest[1:]
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
    if not host:
        raise ValueError(f"invalid relay: {value!r}")
    if port is None or port == "":
        return host, DEFAULT_PORTS.get(security, 587)
    try:
        number = int(port)
    except ValueError:
        raise ValueError(f"invalid relay port: {port!r}") from None
    if not 0 < number < 65536:
        raise ValueError(f"invalid relay port: {number}")
    return host, number


def unavailable_reason(config: ServerConfig) -> str | None:
    """Why replies cannot work with this configuration (``None``: they can)."""
    if not pdfexport.available():
        return "the reply option needs reportlab: pip install 'poubelmail[pdf]'"
    if not config.reply_relay:
        try:
            import dns.resolver  # noqa: F401
        except ImportError:
            return (
                "the reply option needs a relay (--reply-relay) or dnspython to deliver to the "
                "MX of the sender: pip install 'poubelmail[quality-dns]'"
            )
    return None


def skip_reason(
    message: StoredMessage,
    parsed: ParsedMessage,
    own_address: str,
    ignore_auto_submitted: bool = False,
) -> str | None:
    """Why ``message`` must not be answered (``None``: it can be).

    With ``ignore_auto_submitted`` the ``Auto-Submitted`` header no longer prevents the reply,
    except for ``auto-replied``: the replies of poubelmail and of other servers are still never
    answered, so the option cannot create a loop.
    """
    if message.kind != "message":
        return "not a delivered message"
    if not message.mail_from:
        return "null sender (bounce or automatic message)"
    address = parseaddr(message.mail_from)[1]
    if "@" not in address or " " in address:
        return f"invalid sender {message.mail_from!r}"
    local = address.rpartition("@")[0].lower()
    if local in _SYSTEM_SENDERS:
        return f"system sender <{address}>"
    if address.lower() == own_address.lower():
        return "the message comes from the reply address itself"
    for name, value in parsed.headers:
        if name.lower() != "auto-submitted":
            continue
        kind = value.strip().lower()
        if kind == "no" or (ignore_auto_submitted and kind != "auto-replied"):
            continue
        return f"automatic message (Auto-Submitted: {value.strip()})"
    return None


def _slug(text: str, limit: int = 50) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:limit]


@dataclass
class ReplyRecord:
    """The outcome of one reply, kept for ``GET /api/replies``."""

    time: float
    box: str
    message_id: int
    to: str
    status: str  # sent | skipped | failed
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "time": iso(self.time),
            "box": self.box,
            "message_id": self.message_id,
            "to": self.to,
            "status": self.status,
            "detail": self.detail,
        }


class ReplyService:
    """Builds and sends the PDF replies in a background thread."""

    def __init__(self, storage: Storage, config: ServerConfig, hostname: str | None = None) -> None:
        self.storage = storage
        self.config = config
        self.hostname = hostname or config.hostname or socket.getfqdn() or "localhost"
        self.history: deque[ReplyRecord] = deque(maxlen=HISTORY_SIZE)
        self._queue: queue.Queue[tuple[str, int] | None] = queue.Queue(QUEUE_SIZE)
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._recent: dict[str, deque[float]] = {}
        self._resolver: DnsPythonResolver | None = None
        #: Port of the MX servers (25; only the tests change it).
        self.mx_port = 25
        self.security = config.reply_security.lower()
        if self.security not in SECURITY_MODES:
            raise ValueError(f"reply security must be one of: {', '.join(SECURITY_MODES)}")
        if config.reply_relay:
            parse_relay(config.reply_relay, self.security)  # fail early on a typo

    @property
    def from_address(self) -> str:
        return self.config.reply_from or f"poubelmail@{self.hostname}"

    # ------------------------------------------------------------------ queue

    def submit(self, box: str, message_id: int) -> None:
        """Answer the stored message in the background (never blocks the SMTP session)."""
        with self._lock:
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run, name="poubelmail-reply", daemon=True
                )
                self._thread.start()
        try:
            self._queue.put_nowait((box, message_id))
        except queue.Full:
            self._record(box, message_id, "", "failed", "the reply queue is full")
            log.warning("reply queue full: no PDF reply for message %s of %s", message_id, box)

    def wait_idle(self, timeout: float = 10.0) -> bool:
        """Wait until every submitted reply has been handled (for the tests)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks:
            if time.monotonic() > deadline:
                return False
            time.sleep(0.01)
        return True

    def stop(self) -> None:
        thread = self._thread
        if thread is not None and thread.is_alive():
            self._queue.put(None)
            thread.join(timeout=5)
        self._thread = None

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    return
                self.reply_to(*item)
            except Exception:  # the worker must survive anything
                log.exception("unexpected error while answering message %s of %s", item[1], item[0])  # type: ignore[index]
            finally:
                self._queue.task_done()

    # ------------------------------------------------------------------ one reply

    def _record(self, box: str, message_id: int, to: str, status: str, detail: str = "") -> None:
        self.history.append(ReplyRecord(time.time(), box, message_id, to, status, detail))

    def _rate_limited(self, sender: str) -> bool:
        count, window = RATE_LIMIT
        now = time.monotonic()
        times = self._recent.setdefault(sender.lower(), deque())
        while times and now - times[0] > window:
            times.popleft()
        if len(times) >= count:
            return True
        times.append(now)
        return False

    def reply_to(self, box: str, message_id: int) -> bool:
        """Build and send the reply to a stored message. Returns whether it was sent."""
        message = self.storage.get_message(box, message_id)
        if message is None:  # deleted in the meantime
            self._record(box, message_id, "", "skipped", "the message no longer exists")
            return False
        parsed = parse_message(message.raw)
        recipient = parseaddr(message.mail_from)[1]
        reason = skip_reason(
            message,
            parsed,
            self.from_address,
            ignore_auto_submitted=self.config.reply_ignore_auto_submitted,
        )
        if reason is None and self._rate_limited(recipient):
            reason = f"rate limit reached for <{recipient}> ({RATE_LIMIT[0]} per hour)"
        if reason is not None:
            self._record(box, message_id, recipient, "skipped", reason)
            log.info("no PDF reply for message %s of %s: %s", message_id, box, reason)
            return False
        try:
            reply = self.build_reply(message, parsed)
            self.deliver(reply)
        except Exception as exc:
            self._record(box, message_id, recipient, "failed", str(exc))
            log.warning(
                "PDF reply for message %s of %s to <%s> failed: %s",
                message_id,
                box,
                recipient,
                exc,
            )
            return False
        self._record(box, message_id, recipient, "sent")
        log.info("sent the PDF of message %s of %s to <%s>", message_id, box, recipient)
        return True

    def _analyze(self, message: StoredMessage):
        settings = settings_for_box(message.box, self.storage.get_user_quality(message.box))
        want_dns = self.config.quality_dns if settings.dns is None else settings.dns
        resolver = None
        if want_dns:
            if self._resolver is None:
                self._resolver = DnsPythonResolver()
            resolver = self._resolver
        report = analyze(
            message.raw,
            mail_from=message.mail_from,
            rcpt_tos=message.rcpt_tos,
            received_at=message.received_at,
            mail_type=settings.mail_type or "auto",
            providers=settings.providers or None,
            dns=resolver,
            settings=settings,
        )
        return report.to_dict(min_severity=settings.min_severity or Severity.INFO)

    def build_reply(self, message: StoredMessage, parsed: ParsedMessage) -> EmailMessage:
        """The e-mail to send back: an explanation and the PDF of ``message``."""
        # Imported here: the web module needs Flask, which only the server has.
        from poubelmail.web import detail_dict

        quality = self._analyze(message)
        entry = pdfexport.PdfEntry(detail_dict(message, parsed), quality, parsed.attachments)
        pdf = pdfexport.build_pdf([entry])
        subject = message.subject or "(no subject)"
        reply = EmailMessage()
        reply["From"] = self.from_address
        reply["To"] = parseaddr(message.mail_from)[1]
        reply["Subject"] = subject if subject.lower().startswith("re:") else f"Re: {subject}"
        reply["Date"] = formatdate(localtime=True)
        reply["Message-ID"] = make_msgid(domain=self.hostname)
        original_id = next((v for n, v in parsed.headers if n.lower() == "message-id"), "").strip()
        if original_id:
            reply["In-Reply-To"] = original_id
            reply["References"] = original_id
        reply["Auto-Submitted"] = "auto-replied"
        reply["X-Auto-Response-Suppress"] = "All"
        reply["X-Poubelmail-Reply"] = f"{message.box}/{message.id}"
        lines = [
            "This is an automatic reply of poubelmail.",
            "",
            f'Your message "{subject}" was received by the mailbox "{message.box}" on '
            f"{iso(message.received_at)}.",
            f"Quality: {quality['grade']} {quality['score']}/100 "
            f"(worst provider: {quality['lowest_score']}/100) - {quality['verdict']}.",
            "",
            "The attached PDF contains the message (headers, text, HTML, raw source, "
            "attachments) and its detailed quality report for every provider.",
        ]
        reply.set_content("\n".join(lines) + "\n")
        name = f"{message.box}-{message.id}" + (f"-{_slug(subject)}" if _slug(subject) else "")
        reply.add_attachment(pdf, maintype="application", subtype="pdf", filename=f"{name}.pdf")
        return reply

    # ------------------------------------------------------------------ delivery

    def deliver(self, reply: EmailMessage) -> None:
        """Send ``reply`` through the relay, or to the MX of the recipient."""
        recipient = parseaddr(str(reply["To"]))[1]
        if self.config.reply_relay:
            host, port = parse_relay(self.config.reply_relay, self.security)
            self._send(reply, recipient, host, port, relay=True)
            return
        domain = recipient.rpartition("@")[2]
        errors: list[str] = []
        for host in self._mx_hosts(domain):
            try:
                self._send(reply, recipient, host, self.mx_port, relay=False)
                return
            except (OSError, smtplib.SMTPException) as exc:
                errors.append(f"{host}: {exc}")
        raise ReplyError(f"no MX of {domain} accepted the message ({'; '.join(errors)})")

    @staticmethod
    def _mx_hosts(domain: str) -> list[str]:
        import dns.exception
        import dns.resolver

        try:
            answers = sorted(
                dns.resolver.resolve(domain, "MX", lifetime=10),
                key=lambda r: r.preference,  # type: ignore[attr-defined]
            )
            hosts = [str(r.exchange).rstrip(".") for r in answers]  # type: ignore[attr-defined]
            hosts = [h for h in hosts if h]  # a null MX ("0 .") leaves nothing
        except dns.resolver.NoAnswer:
            hosts = [domain]  # RFC 5321: no MX record, the domain itself
        except dns.exception.DNSException as exc:
            raise ReplyError(f"cannot find the MX of {domain}: {exc}") from exc
        if not hosts:
            raise ReplyError(f"{domain} does not accept mail (null MX)")
        return hosts

    def _send(self, reply: EmailMessage, recipient: str, host: str, port: int, *, relay: bool):
        if relay:
            context = ssl.create_default_context()
        else:  # opportunistic encryption towards other MTAs, like every mail server
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        security = self.security if relay else "starttls"
        connection: smtplib.SMTP
        if security == "ssl":
            connection = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=context)
        else:
            connection = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with connection:
            connection.ehlo(self.hostname)
            if security == "starttls" and connection.has_extn("starttls"):
                connection.starttls(context=context)
                connection.ehlo(self.hostname)
            if relay and self.config.reply_user:
                connection.login(self.config.reply_user, self.config.reply_password or "")
            # A single recipient: when it is refused, smtplib raises SMTPRecipientsRefused.
            connection.send_message(
                reply, from_addr=parseaddr(self.from_address)[1], to_addrs=[recipient]
            )
