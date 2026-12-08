"""Clocks. Everything that depends on 'now' takes a Clock so tests and demos can be deterministic."""
from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta


class Clock:
    def now(self) -> datetime:
        return datetime.now(UTC)


class FixedClock(Clock):
    """A clock that only moves when told to. Thread-safe."""

    def __init__(self, start: datetime) -> None:
        if start.tzinfo is None:
            raise ValueError("FixedClock needs a timezone-aware start")
        self._t = start.astimezone(UTC)
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            return self._t

    def advance(self, **kw: float) -> datetime:
        with self._lock:
            self._t += timedelta(**kw)
            return self._t

    def set(self, t: datetime) -> None:
        with self._lock:
            self._t = t.astimezone(UTC)


def iso(t: datetime) -> str:
    """Second-resolution UTC timestamp, sortable as text: 2026-12-07T09:30:00Z."""
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> datetime:
    if not isinstance(s, str) or not s.endswith("Z"):
        raise ValueError(f"not a UTC timestamp: {s!r}")
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
