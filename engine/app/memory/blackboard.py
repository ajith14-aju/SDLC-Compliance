"""Council-isolated private blackboards and read-only central API. @req REQ-020"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.memory.repository import (
    BlackboardStore,
    CouncilPrincipal,
    Version,
)


class CouncilBlackboard:
    """Council-facing API: private read/write and central read-only access."""

    def __init__(self, store: BlackboardStore, principal: CouncilPrincipal) -> None:
        self._store = store
        self._principal = principal

    @property
    def council_id(self) -> str:
        """Return the private namespace this adapter is authorized to access."""
        return self._principal.council_id

    def write_private(self, what: dict[str, Any], why: str, evidence: tuple[str, ...]) -> Version:
        """Append a private update to this principal's council namespace."""
        return self._store.write_private(self._principal, what, why, evidence)

    def get_latest_private(self) -> Version | None:
        """Read the latest private version visible to this council."""
        return self._store.get_latest_private(self._principal)

    def get_private_version(self, version_number: int) -> Version:
        """Read an exact private version in this council's namespace."""
        return self._store.get_private_version(self._principal, version_number)

    def get_latest_central(self) -> Version | None:
        """Read project truth without exposing a central write operation."""
        return self._store.get_latest_central()

    def get_central_version(self, version_number: int) -> Version:
        """Read an exact central version."""
        return self._store.get_central_version(version_number)

    def diff_private(self, from_version: int, to_version: int) -> dict[str, Any]:
        """Compare two versions in this council's namespace."""
        return self._store.diff_private(self._principal, from_version, to_version)

    def replay_private(self, until_ts: datetime) -> dict[str, Any]:
        """Replay this council's namespace to a timestamp."""
        return self._store.replay_private(self._principal, until_ts)

    def diff_central(self, from_version: int, to_version: int) -> dict[str, Any]:
        """Compare two central versions without granting write access."""
        return self._store.diff_central(from_version, to_version)

    def replay_central(self, until_ts: datetime) -> dict[str, Any]:
        """Replay project truth to a timestamp."""
        return self._store.replay_central(until_ts)
