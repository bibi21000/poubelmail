"""HTTP client for the poubelmail REST API (standard library only)."""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

DEFAULT_URL = "http://127.0.0.1:9080"


class PoubelmailError(Exception):
    """Base class of the errors raised by the client."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class NotFoundError(PoubelmailError):
    """The requested mailbox, message or attachment does not exist."""


class WaitTimeoutError(PoubelmailError, TimeoutError):
    """:meth:`PoubelmailClient.wait_for_messages` did not find enough messages in time."""


@dataclass
class Attachment:
    """Description of an attachment (use :meth:`PoubelmailClient.get_attachment` for its data)."""

    index: int
    filename: str
    content_type: str
    size: int


@dataclass
class LogEntry:
    """A line of the server log."""

    id: int
    timestamp: float
    time: datetime
    #: ``"debug"``, ``"info"``, ``"warning"`` or ``"error"``.
    level: str
    logger: str
    message: str


@dataclass
class Box:
    """A mailbox as listed by :meth:`PoubelmailClient.boxes`."""

    name: str
    count: int
    last_received: datetime | None
    max_size: int | None


@dataclass
class MessageSummary:
    """A message as listed by :meth:`PoubelmailClient.list_messages`."""

    id: int
    box: str
    #: ``"message"`` for a delivered message, ``"rejected"`` for a rejected-envelope record.
    kind: str
    received_at: datetime
    timestamp: float
    mail_from: str
    rcpt_to: str
    rcpt_tos: list[str]
    from_: str
    to: str
    subject: str
    size: int
    attachment_count: int
    smtp_code: int | None = None
    smtp_reply: str | None = None

    @property
    def rejected(self) -> bool:
        return self.kind == "rejected"


@dataclass
class Message(MessageSummary):
    """A complete message: headers, bodies and attachments."""

    headers: list[tuple[str, str]] = field(default_factory=list)
    text: str = ""
    html: str = ""
    attachments: list[Attachment] = field(default_factory=list)
    raw: str = ""

    def header(self, name: str, default: str | None = None) -> str | None:
        """Return the (last) value of a header, case-insensitively."""
        value = default
        for key, val in self.headers:
            if key.lower() == name.lower():
                value = val
        return value

    def header_all(self, name: str) -> list[str]:
        """Return every value of a header (e.g. ``Received``)."""
        return [val for key, val in self.headers if key.lower() == name.lower()]


def _parse_date(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _summary_args(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": data["id"],
        "box": data["box"],
        "kind": data["kind"],
        "received_at": _parse_date(data["received_at"]),
        "timestamp": data["timestamp"],
        "mail_from": data["mail_from"],
        "rcpt_to": data["rcpt_to"],
        "rcpt_tos": list(data["rcpt_tos"]),
        "from_": data["from"],
        "to": data["to"],
        "subject": data["subject"],
        "size": data["size"],
        "attachment_count": data["attachments"]
        if isinstance(data["attachments"], int)
        else len(data["attachments"]),
        "smtp_code": data.get("smtp_code"),
        "smtp_reply": data.get("smtp_reply"),
    }


def _to_summary(data: dict[str, Any]) -> MessageSummary:
    return MessageSummary(**_summary_args(data))


def _to_message(data: dict[str, Any]) -> Message:
    return Message(
        **_summary_args(data),
        headers=[(h["name"], h["value"]) for h in data["headers"]],
        text=data["text"],
        html=data["html"],
        attachments=[Attachment(**a) for a in data["attachments"]],
        raw=data["raw"],
    )


def mailbox_name(address_or_box: str) -> str:
    """Return the mailbox name of an address (its lower-cased local part)."""
    local = address_or_box.rpartition("@")[0] if "@" in address_or_box else address_or_box
    return local.strip().lower()


class PoubelmailClient:
    """Client of the poubelmail REST API.

    :param base_url: URL of the poubelmail web port, e.g. ``http://127.0.0.1:9080``.
    :param timeout: timeout of every HTTP request, in seconds.
    """

    def __init__(self, base_url: str = DEFAULT_URL, *, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def __repr__(self) -> str:
        return f"PoubelmailClient({self.base_url!r})"

    # ------------------------------------------------------------------ HTTP plumbing

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> bytes:
        url = self.base_url + path
        if params:
            query = {k: v for k, v in params.items() if v is not None}
            if query:
                url += "?" + urllib.parse.urlencode(query)
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            with contextlib.suppress(ValueError, AttributeError):
                detail = json.loads(detail).get("error", detail)
            error_class = NotFoundError if exc.code == 404 else PoubelmailError
            raise error_class(f"{method} {path}: HTTP {exc.code}: {detail}", exc.code) from None
        except (OSError, http.client.HTTPException) as exc:
            # URLError, timeouts, and resets raised while reading the response (for example
            # when an HTTP proxy from the environment drops the connection) all end up here.
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            raise PoubelmailError(f"cannot reach {self.base_url}: {reason}") from exc

    def _json(self, method: str, path: str, **kwargs: Any) -> Any:
        return json.loads(self._request(method, path, **kwargs))

    @staticmethod
    def _box_path(box: str) -> str:
        return "/api/boxes/" + urllib.parse.quote(mailbox_name(box), safe="")

    # ------------------------------------------------------------------ server

    def health(self) -> dict[str, Any]:
        """Return the server status and settings."""
        return self._json("GET", "/health")

    def logs(
        self,
        *,
        level: str = "debug",
        text: str | None = None,
        since_id: int | None = None,
        limit: int | None = None,
    ) -> list[LogEntry]:
        """Return the server log entries (oldest first) at ``level`` or above.

        :param level: minimum level: ``"debug"``, ``"info"``, ``"warning"`` or ``"error"``.
        :param text: case-insensitive text searched in the message and the logger name.
        :param since_id: only the entries whose id is greater than this one.
        :param limit: keep only the most recent entries (the server default is 500).
        """
        data = self._json(
            "GET",
            "/api/logs",
            params={"level": level, "q": text, "since_id": since_id, "limit": limit},
        )
        return [
            LogEntry(
                id=e["id"],
                timestamp=e["timestamp"],
                time=_parse_date(e["time"]),
                level=e["level"],
                logger=e["logger"],
                message=e["message"],
            )
            for e in data["entries"]
        ]

    def clear_logs(self) -> int:
        """Empty the server log buffer and return how many entries were removed."""
        return int(self._json("DELETE", "/api/logs")["deleted"])

    # ------------------------------------------------------------------ mailboxes and messages

    def boxes(self) -> list[Box]:
        """List the mailboxes."""
        return [
            Box(
                name=b["name"],
                count=b["count"],
                last_received=_parse_date(b["last_received"]) if b["last_received"] else None,
                max_size=b["max_size"],
            )
            for b in self._json("GET", "/api/boxes")
        ]

    def box(self, name: str) -> Mailbox:
        """Return a :class:`Mailbox` helper bound to this client."""
        return Mailbox(self, name)

    def list_messages(
        self,
        box: str,
        *,
        text: str | None = None,
        sender: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        kind: str | None = None,
        since: float | str | datetime | None = None,
        since_id: int | None = None,
        limit: int | None = None,
        newest_first: bool = True,
    ) -> list[MessageSummary]:
        """List the messages of a mailbox.

        :param text: case-insensitive search in the subject, sender, recipients and body.
        :param sender: case-insensitive search in the sender (envelope and ``From`` header).
        :param to: case-insensitive search in the recipient address.
        :param subject: case-insensitive substring of the subject.
        :param kind: ``"message"`` or ``"rejected"``.
        :param since: only the messages received after this epoch, ISO 8601 string or datetime.
        :param since_id: only the messages whose id is greater than this one.
        """
        if isinstance(since, datetime):
            if since.tzinfo is None:
                since = since.replace(tzinfo=timezone.utc)
            since = since.timestamp()
        data = self._json(
            "GET",
            self._box_path(box),
            params={
                "q": text,
                "from": sender,
                "to": to,
                "subject": subject,
                "kind": kind,
                "since": since,
                "since_id": since_id,
                "limit": limit,
                "order": "desc" if newest_first else "asc",
            },
        )
        return [_to_summary(m) for m in data["messages"]]

    def get_message(self, box: str, message_id: int) -> Message:
        """Return a message by id."""
        return _to_message(self._json("GET", f"{self._box_path(box)}/id/{int(message_id)}"))

    def get_message_by_subject(self, box: str, subject: str, *, index: int = 0) -> Message:
        """Return the message whose subject equals ``subject`` (``index`` 0 is the newest)."""
        path = f"{self._box_path(box)}/{urllib.parse.quote(subject, safe='')}"
        return _to_message(self._json("GET", path, params={"index": index}))

    def get_raw(self, box: str, message_id: int) -> bytes:
        """Return the raw RFC 5322 message (headers included)."""
        return self._request(
            "GET", f"{self._box_path(box)}/id/{int(message_id)}", params={"format": "raw"}
        )

    def get_attachment(self, box: str, message_id: int, index: int) -> bytes:
        """Download an attachment."""
        return self._request(
            "GET", f"{self._box_path(box)}/id/{int(message_id)}/attachment/{int(index)}"
        )

    def delete_message(self, box: str, message_id: int) -> None:
        self._request("DELETE", f"{self._box_path(box)}/id/{int(message_id)}")

    def clear_box(self, box: str) -> int:
        """Delete every message of a mailbox and return how many were deleted."""
        return int(self._json("DELETE", self._box_path(box))["deleted"])

    # ------------------------------------------------------------------ waiting

    def wait_for_messages(
        self,
        box: str | None = None,
        *,
        subject: str | re.Pattern[str] | None = None,
        recipient: str | None = None,
        sender: str | None = None,
        text: str | None = None,
        count: int = 1,
        timeout: float = 10.0,
        interval: float = 0.2,
        since_id: int | None = None,
        include_rejected: bool = False,
    ) -> list[Message]:
        """Wait until at least ``count`` messages match, then return them (oldest first).

        :param box: the mailbox name. Optional when ``recipient`` is given.
        :param subject: exact subject (case-insensitive) or a compiled regular expression
            (searched in the subject).
        :param recipient: a recipient address. The mailbox is deduced from it when ``box`` is
            omitted, and a full address (with ``@``) must be one of the message recipients.
        :param sender: case-insensitive substring of the sender.
        :param text: case-insensitive text searched in the message.
        :param count: how many matching messages are expected.
        :param timeout: how long to wait, in seconds.
        :param interval: polling interval, in seconds.
        :param since_id: ignore the messages whose id is lower than or equal to this one.
        :param include_rejected: also return the rejected-envelope records.
        :raises WaitTimeoutError: when fewer than ``count`` messages arrived before ``timeout``.
        """
        if box is None:
            if not recipient:
                raise ValueError("either box or recipient is required")
            box = mailbox_name(recipient)
        if count < 1:
            raise ValueError("count must be at least 1")
        wanted_rcpt = recipient.lower() if recipient and "@" in recipient else None
        exact_subject = subject if isinstance(subject, str) else None
        deadline = time.monotonic() + timeout
        matches: list[MessageSummary] = []
        while True:
            candidates = self.list_messages(
                box,
                text=text,
                sender=sender,
                subject=exact_subject,
                kind=None if include_rejected else "message",
                since_id=since_id,
                newest_first=False,
            )
            matches = [m for m in candidates if _matches(m, subject, exact_subject, wanted_rcpt)]
            if len(matches) >= count:
                return [self.get_message(box, m.id) for m in matches]
            if time.monotonic() >= deadline:
                break
            time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
        criteria = {
            "subject": subject.pattern if isinstance(subject, re.Pattern) else subject,
            "recipient": recipient,
            "sender": sender,
            "text": text,
        }
        shown = ", ".join(f"{k}={v!r}" for k, v in criteria.items() if v)
        raise WaitTimeoutError(
            f"timeout after {timeout}s: expected {count} message(s) in box {box!r} "
            f"({shown or 'no filter'}), found {len(matches)}"
        )

    # ------------------------------------------------------------------ users

    def create_user(self, name: str, max_size: int | str | None = None) -> dict[str, Any]:
        """Create (or update) a user with a maximum message size (``"200k"``, ``1048576``...).

        Without ``max_size`` the server default (100k) is used.
        """
        body: dict[str, Any] = {"name": name}
        if max_size is not None:
            body["max_size"] = max_size
        return self._json("POST", "/api/users", body=body)

    def users(self) -> list[dict[str, Any]]:
        return self._json("GET", "/api/users")

    def delete_user(self, name: str) -> None:
        self._request("DELETE", "/api/users/" + urllib.parse.quote(name, safe=""))

    # ------------------------------------------------------------------ SMTP credentials

    def auths(self) -> list[dict[str, Any]]:
        """List the SMTP credentials (without the passwords)."""
        return self._json("GET", "/api/auths")["auths"]

    def set_auth(self, username: str, password: str) -> dict[str, Any]:
        """Create or update SMTP credentials."""
        return self._json("POST", "/api/auths", body={"username": username, "password": password})

    def delete_auth(self, username: str) -> None:
        self._request("DELETE", "/api/auths/" + urllib.parse.quote(username, safe=""))


def _matches(
    message: MessageSummary,
    subject: str | re.Pattern[str] | None,
    exact_subject: str | None,
    wanted_rcpt: str | None,
) -> bool:
    if isinstance(subject, re.Pattern) and not subject.search(message.subject):
        return False
    if exact_subject is not None and message.subject.lower() != exact_subject.lower():
        return False
    return not (wanted_rcpt and wanted_rcpt not in (r.lower() for r in message.rcpt_tos))


class Mailbox:
    """A mailbox bound to a client, for terser tests."""

    def __init__(self, client: PoubelmailClient, name: str) -> None:
        self.client = client
        self.name = mailbox_name(name)

    def __repr__(self) -> str:
        return f"Mailbox({self.name!r})"

    def address(self, domain: str = "example.com") -> str:
        """An address that delivers into this mailbox."""
        return f"{self.name}@{domain}"

    def messages(self, **filters: Any) -> list[MessageSummary]:
        return self.client.list_messages(self.name, **filters)

    def wait_for_messages(self, **kwargs: Any) -> list[Message]:
        return self.client.wait_for_messages(self.name, **kwargs)

    def clear(self) -> int:
        return self.client.clear_box(self.name)
