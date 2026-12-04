"""Deterministic blackboard patch creation and replay. @req REQ-020"""

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785

from app.json_types import validate_json_value


class VersionPrunedError(LookupError):
    """Raised when retention removed a version needed for reconstruction."""


def create_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Return a deterministic top-level set/delete patch."""
    set_values = {
        key: after[key] for key in sorted(after) if key not in before or before[key] != after[key]
    }
    deleted = sorted(key for key in before if key not in after)
    return {"set": set_values, "delete": deleted}


def apply_diff(state: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """Apply a validated set/delete patch without mutating its input."""
    updated = dict(state)
    set_values = changes.get("set", {})
    deleted = changes.get("delete", [])
    if not isinstance(set_values, dict) or not isinstance(deleted, list):
        raise ValueError("blackboard diff must contain set and delete collections")
    for key in deleted:
        if not isinstance(key, str):
            raise ValueError("blackboard diff delete keys must be strings")
        updated.pop(key, None)
    for key, value in set_values.items():
        if not isinstance(key, str):
            raise ValueError("blackboard diff set keys must be strings")
        updated[key] = value
    return updated


def canonical_version_hash(
    *,
    namespace_id: str,
    version_number: int,
    council_id: str | None,
    actor_id: str,
    reason: str,
    evidence: tuple[str, ...],
    changes: dict[str, Any],
    state: dict[str, Any],
) -> str:
    """Hash every immutable blackboard field that is tied to its ledger reference."""
    payload = {
        "namespace_id": namespace_id,
        "version_number": version_number,
        "council_id": council_id,
        "actor_id": actor_id,
        "reason": reason,
        "evidence": list(evidence),
        "changes": changes,
        "state": state,
    }
    return hashlib.sha256(rfc8785.dumps(validate_json_value(payload))).hexdigest()
