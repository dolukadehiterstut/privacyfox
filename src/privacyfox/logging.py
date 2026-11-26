"""In-memory logging.

privacyFox never writes logs to disk by default.  A bounded ring buffer is
kept for the GUI's diagnostics pane, and an optional stderr handler is
enabled with ``PRIVACYFOX_STDERR_LOG=1`` for development.  Nothing is ever
appended to a file, and the buffer is cleared when the process exits.
"""

from __future__ import annotations

import collections
import logging
import os
import sys
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

_MAX_RECORDS = 500
_LOCK = threading.Lock()
_BUFFER: collections.deque[LogEntry] = collections.deque(maxlen=_MAX_RECORDS)
_INSTALLED = False


@dataclass(frozen=True, slots=True)
class LogEntry:
    timestamp: datetime
    level: str
    logger: str
    message: str

    def render(self) -> str:
        stamp = self.timestamp.astimezone().strftime("%H:%M:%S")
        return f"{stamp} {self.level:<7} {self.message}"


class _RingHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - defensive, logging must not raise
            message = "<unrenderable log record>"
        entry = LogEntry(
            timestamp=datetime.fromtimestamp(record.created, tz=UTC),
            level=record.levelname,
            logger=record.name,
            message=message,
        )
        with _LOCK:
            _BUFFER.append(entry)


def install(level: int | None = None) -> None:
    """Install the ring buffer once.

    Repeated calls are harmless.  The level defaults to ``INFO`` or to
    ``PRIVACYFOX_LOG_LEVEL`` when set.
    """

    global _INSTALLED
    with _LOCK:
        if _INSTALLED:
            return
        if level is None:
            level = _level_from_environment()
        root = logging.getLogger()
        root.setLevel(level)
        root.addHandler(_RingHandler())
        if os.environ.get("PRIVACYFOX_STDERR_LOG") == "1":
            stream = logging.StreamHandler(sys.stderr)
            stream.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
            root.addHandler(stream)
        _INSTALLED = True


def _level_from_environment() -> int:
    raw = os.environ.get("PRIVACYFOX_LOG_LEVEL", "INFO").upper()
    return getattr(logging, raw, logging.INFO)


def snapshot() -> tuple[LogEntry, ...]:
    with _LOCK:
        return tuple(_BUFFER)


def render(entries: Iterable[LogEntry] | None = None) -> str:
    source = snapshot() if entries is None else entries
    return "\n".join(entry.render() for entry in source)


def clear() -> None:
    with _LOCK:
        _BUFFER.clear()
