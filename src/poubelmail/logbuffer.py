"""In-memory ring buffer of the server logs, shown in the web UI and through ``/api/logs``."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass

#: Names of the levels accepted by the API, with their numeric value.
LEVELS: dict[str, int] = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
}

DEFAULT_CAPACITY = 2000


@dataclass(frozen=True)
class LogEntry:
    """One captured log record."""

    id: int
    timestamp: float
    level: str
    levelno: int
    logger: str
    message: str


class LogBuffer(logging.Handler):
    """A logging handler that keeps the last ``capacity`` records.

    Entries get increasing ids, so that a reader can ask for what is new with ``since_id``.
    Entries older than ``retention_days`` are dropped (``0`` keeps them until the capacity
    pushes them out).
    """

    def __init__(self, capacity: int = DEFAULT_CAPACITY, retention_days: float = 0) -> None:
        super().__init__(level=logging.DEBUG)
        if capacity < 1:
            raise ValueError("the log buffer must hold at least one entry")
        self.capacity = capacity
        self.retention_days = retention_days
        self._entries: deque[LogEntry] = deque(maxlen=capacity)
        self._next_id = 1
        self._entries_lock = threading.Lock()
        self._formatter = logging.Formatter()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
            if record.exc_info:
                message += "\n" + self._formatter.formatException(record.exc_info)
        except Exception:  # a broken log call must never break the server
            message = str(record.msg)
        with self._entries_lock:
            self._purge_expired_locked()
            self._entries.append(
                LogEntry(
                    id=self._next_id,
                    timestamp=record.created or time.time(),
                    level=record.levelname.lower(),
                    levelno=record.levelno,
                    logger=record.name,
                    message=message,
                )
            )
            self._next_id += 1

    def _purge_expired_locked(self) -> int:
        """Drop the entries older than the retention period (the lock must be held)."""
        if self.retention_days <= 0:
            return 0
        cutoff = time.time() - self.retention_days * 86400
        removed = 0
        while self._entries and self._entries[0].timestamp < cutoff:
            self._entries.popleft()
            removed += 1
        return removed

    def purge_expired(self) -> int:
        """Delete the entries older than the retention period and return how many."""
        with self._entries_lock:
            return self._purge_expired_locked()

    @property
    def last_id(self) -> int:
        """The id of the most recent entry (0 when nothing was logged yet)."""
        with self._entries_lock:
            return self._next_id - 1

    def entries(
        self,
        *,
        level: str | int = "debug",
        text: str | None = None,
        since_id: int | None = None,
        limit: int | None = None,
    ) -> list[LogEntry]:
        """Return the entries (oldest first) at ``level`` or above.

        ``text`` is a case-insensitive substring searched in the message and the logger name;
        ``since_id`` keeps the entries that are newer; ``limit`` keeps the most recent ones.
        """
        minimum = LEVELS[level] if isinstance(level, str) else level
        needle = text.lower() if text else None
        with self._entries_lock:
            self._purge_expired_locked()
            snapshot = list(self._entries)
        result = [
            entry
            for entry in snapshot
            if entry.levelno >= minimum
            and (since_id is None or entry.id > since_id)
            and (
                needle is None or needle in entry.message.lower() or needle in entry.logger.lower()
            )
        ]
        if limit is not None and limit > 0:
            result = result[-limit:]
        return result

    def clear(self) -> int:
        """Forget every entry and return how many were removed (ids keep increasing)."""
        with self._entries_lock:
            count = len(self._entries)
            self._entries.clear()
        return count
