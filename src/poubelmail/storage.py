"""SQLite storage: messages, per-user settings and SMTP credentials."""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from poubelmail.mailparse import parse_message

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    box         TEXT    NOT NULL,
    received_at REAL    NOT NULL,
    kind        TEXT    NOT NULL DEFAULT 'message',
    mail_from   TEXT    NOT NULL,
    rcpt_to     TEXT    NOT NULL,
    rcpt_tos    TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    from_header TEXT    NOT NULL,
    to_header   TEXT    NOT NULL,
    size        INTEGER NOT NULL,
    attachments INTEGER NOT NULL DEFAULT 0,
    smtp_code   INTEGER,
    smtp_reply  TEXT,
    subject_lc  TEXT    NOT NULL,
    from_lc     TEXT    NOT NULL,
    rcpt_lc     TEXT    NOT NULL,
    search_text TEXT    NOT NULL,
    raw         BLOB    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_box ON messages (box, id);
CREATE INDEX IF NOT EXISTS idx_messages_received ON messages (received_at);
CREATE TABLE IF NOT EXISTS users (
    name       TEXT PRIMARY KEY,
    max_size   INTEGER NOT NULL,
    created_at REAL NOT NULL,
    quality    TEXT NOT NULL DEFAULT '{}',
    origin     TEXT NOT NULL DEFAULT 'web',
    had_messages INTEGER NOT NULL DEFAULT 0,
    reply      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auths (
    username   TEXT PRIMARY KEY,
    password   TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

_SUMMARY_COLUMNS = (
    "id, box, received_at, kind, mail_from, rcpt_to, rcpt_tos, subject, from_header, "
    "to_header, size, attachments, smtp_code, smtp_reply"
)

#: A user last written from the web UI (kept for good) or through the API (removed when emptied).
ORIGIN_WEB = "web"
ORIGIN_API = "api"

KIND_MESSAGE = "message"
KIND_REJECTED = "rejected"


def iso(timestamp: float) -> str:
    """Format an epoch timestamp as an ISO 8601 UTC string."""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


@dataclass
class StoredMessage:
    """A message (or a rejected-envelope record) as stored in the database."""

    id: int
    box: str
    received_at: float
    kind: str
    mail_from: str
    rcpt_to: str
    rcpt_tos: list[str] = field(default_factory=list)
    subject: str = ""
    from_header: str = ""
    to_header: str = ""
    size: int = 0
    attachments: int = 0
    smtp_code: int | None = None
    smtp_reply: str | None = None
    raw: bytes = b""


@dataclass
class BoxSummary:
    """A mailbox as listed by ``/api/boxes``."""

    name: str
    count: int
    last_received: float | None
    max_size: int | None


#: Phases of an SMTP session in which a recipient or a message can be refused.
STAGE_RCPT = "RCPT TO"
STAGE_DATA = "DATA"
STAGE_DISCONNECT = "disconnect"


def build_rejection_raw(
    mail_from: str,
    rcpt_to: str,
    code: int | None,
    reply: str,
    stage: str = STAGE_RCPT,
) -> bytes:
    """Build the pseudo-message stored in the sender's box when a recipient is rejected.

    ``stage`` tells which part of the session failed: the ``RCPT TO`` command, the ``DATA``
    phase (the whole message was refused) or the connection itself, dropped without any reply
    (``code`` is then ``None``).
    """
    if stage == STAGE_DISCONNECT:
        subject = f"Connection dropped: RCPT TO:<{rcpt_to}>"
        summary = "The SMTP server closed the connection without replying."
    elif stage == STAGE_DATA:
        subject = f"Rejected: DATA after RCPT TO:<{rcpt_to}> ({code})"
        summary = "The SMTP server refused the message after DATA, for all its recipients."
    else:
        subject = f"Rejected: RCPT TO:<{rcpt_to}> ({code})"
        summary = "The SMTP server rejected a recipient of this envelope."
    lines = [
        f"Subject: {subject}",
        f"From: poubelmail <{mail_from or ''}>",
        f"To: {rcpt_to}",
        "X-Poubelmail-Rejected: yes",
        f"X-Poubelmail-Mail-From: {mail_from}",
        f"X-Poubelmail-Rcpt-To: {rcpt_to}",
        f"X-Poubelmail-Smtp-Code: {code if code is not None else ''}",
        "Content-Type: text/plain; charset=utf-8",
        "",
        summary,
        "",
        f"MAIL FROM: <{mail_from}>",
        f"RCPT TO:   <{rcpt_to}>",
        f"Reply:     {reply}",
        "",
    ]
    return "\r\n".join(lines).encode("utf-8", "replace")


class Storage:
    """Thread-safe SQLite storage with automatic purging of old messages."""

    def __init__(
        self,
        path: str = ":memory:",
        *,
        retention_days: float = 30.0,
        max_messages: int = 200,
    ) -> None:
        self.path = path
        self.retention_days = retention_days
        self.max_messages = max_messages
        if path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            columns = {r[1] for r in self._conn.execute("PRAGMA table_info(users)")}
            for column, ddl in (
                ("quality", "TEXT NOT NULL DEFAULT '{}'"),
                ("origin", "TEXT NOT NULL DEFAULT 'web'"),  # old users are kept for good
                ("had_messages", "INTEGER NOT NULL DEFAULT 0"),
                ("reply", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if column not in columns:  # database created by an older version
                    self._conn.execute(f"ALTER TABLE users ADD COLUMN {column} {ddl}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ messages

    def add_message(
        self,
        *,
        box: str,
        mail_from: str,
        rcpt_to: str,
        rcpt_tos: list[str],
        raw: bytes,
        kind: str = KIND_MESSAGE,
        smtp_code: int | None = None,
        smtp_reply: str | None = None,
        received_at: float | None = None,
    ) -> int:
        """Store a message copy in ``box`` and return its id."""
        parsed = parse_message(raw)
        now = time.time() if received_at is None else received_at
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO messages (box, received_at, kind, mail_from, rcpt_to, rcpt_tos,
                    subject, from_header, to_header, size, attachments, smtp_code, smtp_reply,
                    subject_lc, from_lc, rcpt_lc, search_text, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    box,
                    now,
                    kind,
                    mail_from,
                    rcpt_to,
                    json.dumps(rcpt_tos),
                    parsed.subject,
                    parsed.from_header,
                    parsed.to_header,
                    len(raw),
                    len(parsed.attachments),
                    smtp_code,
                    smtp_reply,
                    parsed.subject.lower(),
                    f"{mail_from} {parsed.from_header}".lower(),
                    rcpt_to.lower(),
                    parsed.search_text,
                    raw,
                ),
            )
            self._conn.commit()
            message_id = int(cursor.lastrowid or 0)
            self._prune_users()  # marks the users that have now had a message
            self.purge()
        return message_id

    def add_rejection(
        self,
        *,
        sender: str,
        box: str,
        rcpt_to: str,
        code: int | None,
        reply: str,
        stage: str = STAGE_RCPT,
    ) -> int:
        """Record a rejected recipient (or message) in the sender's box (``box``)."""
        return self.add_message(
            box=box,
            mail_from=sender,
            rcpt_to=rcpt_to,
            rcpt_tos=[rcpt_to],
            raw=build_rejection_raw(sender, rcpt_to, code, reply, stage),
            kind=KIND_REJECTED,
            smtp_code=code,
            smtp_reply=reply,
        )

    @staticmethod
    def _to_message(row: sqlite3.Row, with_raw: bool = False) -> StoredMessage:
        return StoredMessage(
            id=row["id"],
            box=row["box"],
            received_at=row["received_at"],
            kind=row["kind"],
            mail_from=row["mail_from"],
            rcpt_to=row["rcpt_to"],
            rcpt_tos=json.loads(row["rcpt_tos"]),
            subject=row["subject"],
            from_header=row["from_header"],
            to_header=row["to_header"],
            size=row["size"],
            attachments=row["attachments"],
            smtp_code=row["smtp_code"],
            smtp_reply=row["smtp_reply"],
            raw=bytes(row["raw"]) if with_raw else b"",
        )

    def list_messages(
        self,
        box: str,
        *,
        text: str | None = None,
        sender: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        kind: str | None = None,
        since: float | None = None,
        since_id: int | None = None,
        limit: int | None = None,
        newest_first: bool = True,
    ) -> list[StoredMessage]:
        """List the messages of a box. All text filters are case-insensitive substrings."""
        self.purge_expired()
        where = ["box = ?"]
        params: list[object] = [box]
        if text:
            where.append("instr(search_text, ?) > 0")
            params.append(text.lower())
        if sender:
            where.append("instr(from_lc, ?) > 0")
            params.append(sender.lower())
        if to:
            where.append("instr(rcpt_lc, ?) > 0")
            params.append(to.lower())
        if subject:
            where.append("instr(subject_lc, ?) > 0")
            params.append(subject.lower())
        if kind:
            where.append("kind = ?")
            params.append(kind)
        if since is not None:
            where.append("received_at > ?")
            params.append(since)
        if since_id is not None:
            where.append("id > ?")
            params.append(since_id)
        order = "DESC" if newest_first else "ASC"
        sql = (
            f"SELECT {_SUMMARY_COLUMNS} FROM messages "
            f"WHERE {' AND '.join(where)} ORDER BY id {order}"
        )
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._to_message(row) for row in rows]

    def get_message(self, box: str, message_id: int) -> StoredMessage | None:
        """Return a message (with its raw content) or ``None``."""
        self.purge_expired()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM messages WHERE box = ? AND id = ?", (box, message_id)
            ).fetchone()
        return self._to_message(row, with_raw=True) if row else None

    def find_by_subject(self, box: str, subject: str) -> list[StoredMessage]:
        """Return the messages whose subject equals ``subject`` (case-insensitive), newest first."""
        self.purge_expired()
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messages WHERE box = ? AND subject_lc = ? ORDER BY id DESC",
                (box, subject.lower()),
            ).fetchall()
        return [self._to_message(row, with_raw=True) for row in rows]

    def delete_message(self, box: str, message_id: int) -> bool:
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM messages WHERE box = ? AND id = ?", (box, message_id)
            )
            self._conn.commit()
            self._prune_users()
        return cursor.rowcount > 0

    def clear_box(self, box: str) -> int:
        """Delete every message of a box and return how many were removed."""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM messages WHERE box = ?", (box,))
            self._conn.commit()
            self._prune_users()
        return cursor.rowcount

    def count(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])

    def list_boxes(self) -> list[BoxSummary]:
        """List the boxes that hold messages or that were configured as users."""
        self.purge_expired()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT name, SUM(cnt) AS count, MAX(last) AS last_received,
                       MAX(max_size) AS max_size
                FROM (
                    SELECT box AS name, COUNT(*) AS cnt, MAX(received_at) AS last, NULL AS max_size
                    FROM messages GROUP BY box
                    UNION ALL
                    SELECT name, 0, NULL, max_size FROM users
                )
                GROUP BY name ORDER BY name
                """
            ).fetchall()
        return [
            BoxSummary(r["name"], int(r["count"] or 0), r["last_received"], r["max_size"])
            for r in rows
        ]

    # ------------------------------------------------------------------ retention

    def purge_expired(self) -> int:
        """Delete the messages older than the retention period."""
        if self.retention_days <= 0:
            return 0
        cutoff = time.time() - self.retention_days * 86400
        with self._lock:
            cursor = self._conn.execute("DELETE FROM messages WHERE received_at < ?", (cutoff,))
            self._conn.commit()
            self._prune_users()
        return cursor.rowcount

    def purge(self) -> int:
        """Apply both retention rules (age and total count). Returns the deleted count."""
        deleted = self.purge_expired()
        if self.max_messages > 0:
            with self._lock:
                cursor = self._conn.execute(
                    "DELETE FROM messages WHERE id NOT IN "
                    "(SELECT id FROM messages ORDER BY id DESC LIMIT ?)",
                    (self.max_messages,),
                )
                self._conn.commit()
                self._prune_users()
            deleted += cursor.rowcount
        return deleted

    # ------------------------------------------------------------------ users

    def set_user(
        self,
        name: str,
        max_size: int,
        quality: dict[str, Any] | None = None,
        *,
        origin: str = ORIGIN_API,
        reply: bool | None = None,
    ) -> bool:
        """Create or update a user. Returns ``True`` when the user was created.

        ``quality`` replaces the stored quality settings; ``None`` keeps them unchanged.
        ``reply`` turns the "PDF reply to the sender" option on or off; ``None`` keeps it.
        ``origin`` says who made the change: a user last written from the web UI
        (:data:`ORIGIN_WEB`) is kept for good; one last written through the API
        (:data:`ORIGIN_API`) is deleted once it has had messages and has none left.
        """
        if origin not in (ORIGIN_WEB, ORIGIN_API):
            raise ValueError(f"origin must be {ORIGIN_WEB!r} or {ORIGIN_API!r}")
        with self._lock:
            exists = self._conn.execute("SELECT 1 FROM users WHERE name = ?", (name,)).fetchone()
            now = time.time()
            if quality is None:
                self._conn.execute(
                    "INSERT INTO users (name, max_size, created_at, origin) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(name) DO UPDATE SET max_size = excluded.max_size, "
                    "origin = excluded.origin",
                    (name, max_size, now, origin),
                )
            else:
                self._conn.execute(
                    "INSERT INTO users (name, max_size, created_at, quality, origin) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
                    "max_size = excluded.max_size, quality = excluded.quality, "
                    "origin = excluded.origin",
                    (name, max_size, now, json.dumps(quality, sort_keys=True), origin),
                )
            if reply is not None:
                self._conn.execute("UPDATE users SET reply = ? WHERE name = ?", (int(reply), name))
            self._conn.commit()
            self._prune_users()
        return exists is None

    def _prune_users(self) -> None:
        """Forget the API-made users whose mailbox has been emptied (lock held by the caller)."""
        has_messages = "EXISTS (SELECT 1 FROM messages WHERE messages.box = users.name)"
        self._conn.execute(
            "UPDATE users SET had_messages = 1 "
            f"WHERE origin = ? AND had_messages = 0 AND {has_messages}",
            (ORIGIN_API,),
        )
        self._conn.execute(
            f"DELETE FROM users WHERE origin = ? AND had_messages = 1 AND NOT {has_messages}",
            (ORIGIN_API,),
        )
        self._conn.commit()

    def get_user_quality(self, name: str) -> dict[str, Any]:
        """The stored quality settings of a user (``{}`` when unknown or never customised)."""
        with self._lock:
            row = self._conn.execute("SELECT quality FROM users WHERE name = ?", (name,)).fetchone()
        return json.loads(row["quality"]) if row else {}

    def get_user_reply(self, name: str) -> bool:
        """Whether the mailbox answers each message with a PDF (``False`` for unknown users)."""
        with self._lock:
            row = self._conn.execute("SELECT reply FROM users WHERE name = ?", (name,)).fetchone()
        return bool(row["reply"]) if row else False

    def get_user_max_size(self, name: str) -> int | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT max_size FROM users WHERE name = ?", (name,)
            ).fetchone()
        return int(row["max_size"]) if row else None

    def list_users(self) -> list[dict[str, object]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT name, max_size, created_at, quality, origin, reply FROM users ORDER BY name"
            ).fetchall()
        users: list[dict[str, object]] = []
        for row in rows:
            user = dict(row)
            user["quality"] = json.loads(user["quality"])  # type: ignore[arg-type]
            user["reply"] = bool(user["reply"])
            users.append(user)
        return users

    def delete_user(self, name: str) -> bool:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM users WHERE name = ?", (name,))
            self._conn.commit()
        return cursor.rowcount > 0

    # ------------------------------------------------------------------ SMTP credentials

    def set_auth(self, username: str, password: str) -> bool:
        """Create or update SMTP credentials. Returns ``True`` when they were created."""
        with self._lock:
            exists = self._conn.execute(
                "SELECT 1 FROM auths WHERE username = ?", (username,)
            ).fetchone()
            self._conn.execute(
                "INSERT INTO auths (username, password, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET password = excluded.password",
                (username, password, time.time()),
            )
            self._conn.commit()
        return exists is None

    def check_auth(self, username: str, password: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT password FROM auths WHERE username = ?", (username,)
            ).fetchone()
        if row is None:
            return False
        return hmac.compare_digest(row["password"].encode(), password.encode())

    def list_auths(self) -> list[dict[str, object]]:
        """List the credentials (the passwords are never returned)."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT username, created_at FROM auths ORDER BY username"
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_auth(self, username: str) -> bool:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM auths WHERE username = ?", (username,))
            self._conn.commit()
        return cursor.rowcount > 0
