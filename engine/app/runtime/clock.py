"""Clock abstraction and UTC system clock. @req REQ-022"""

from datetime import UTC, datetime
from time import monotonic
from typing import Protocol


class Clock(Protocol):
    """Clock interface for deterministic tests."""

    def now(self) -> datetime:
        """Return a timezone-aware current time."""


class SystemClock:
    """Tier 0 real clock."""

    def now(self) -> datetime:
        """Return current UTC time."""
        return datetime.now(UTC)

    def monotonic(self) -> float:
        """Return the process monotonic clock."""
        return monotonic()
