"""Append-only JSON-lines event log, and read-back of its tail."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime

TAIL_BYTES = 20 * 1024


def utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(text: str) -> float | None:
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
    except (TypeError, ValueError):
        return None


class EventLog:
    """One JSON object per line. A write failure never reaches the caller."""

    def __init__(self, path: str, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        self._warned = False

    def write(self, event: str, **fields: object) -> None:
        record = {"ts": utc_iso(self.clock()), "event": event}
        record.update(fields)
        try:
            line = json.dumps(record, default=str, ensure_ascii=True) + "\n"
            with self._lock:
                file_descriptor = os.open(
                    self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640
                )
                with os.fdopen(file_descriptor, "a", encoding="utf-8") as handle:
                    handle.write(line)
        except Exception as error:  # noqa: BLE001 - logging must never break a request
            if not self._warned:
                self._warned = True
                print(f"dcv-start-page: cannot write event log: {error}", file=sys.stderr)

    def last_event(self, event: str, tail_bytes: int = TAIL_BYTES,
                   **match: object) -> dict | None:
        """Return the most recent event of this type within the last tail_bytes of the log.

        Keyword arguments narrow it to records whose fields hold those values.
        """
        try:
            with open(self.path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                offset = max(0, size - tail_bytes)
                handle.seek(offset)
                chunk = handle.read()
        except OSError:
            return None
        lines = chunk.split(b"\n")
        if offset > 0 and lines:
            lines = lines[1:]  # the first line is probably cut
        for raw_line in reversed(lines):
            if not raw_line.strip():
                continue
            try:
                record = json.loads(raw_line)
            except ValueError:
                continue
            if not isinstance(record, dict) or record.get("event") != event:
                continue
            if all(record.get(key) == value for key, value in match.items()):
                return record
        return None


class Throttle:
    """Allows a given key at most once per interval. Used to rate-limit repeated errors."""

    def __init__(self, interval: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.interval = interval
        self.clock = clock
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self.clock()
        with self._lock:
            previous = self._last.get(key)
            if previous is not None and now - previous < self.interval:
                return False
            if len(self._last) > 1000:
                self._last.clear()
            self._last[key] = now
            return True
