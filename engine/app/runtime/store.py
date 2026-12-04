"""Tier 0 file store abstraction. @req REQ-008"""

import json
from pathlib import Path
from typing import Protocol

from app.json_types import JsonObject


class Store(Protocol):
    """Persist sanitized run summaries."""

    def save(self, run_id: str, report: JsonObject) -> None:
        """Persist a report without raw scanner messages."""

    def save_evidence(self, evidence_ref: str, evidence: JsonObject) -> None:
        """Persist a sanitized content-addressed evidence record."""


class FileStore:
    """NOT FOR PRODUCTION: local JSON run store."""

    def __init__(self, root: Path) -> None:
        self._root = root

    def save(self, run_id: str, report: JsonObject) -> None:
        """Write one sanitized report keyed by run ID."""
        self._root.mkdir(parents=True, exist_ok=True)
        path = self._root / f"{run_id}.json"
        path.write_text(json.dumps(report, sort_keys=True, indent=2), encoding="utf-8")

    def save_evidence(self, evidence_ref: str, evidence: JsonObject) -> None:
        """Persist an evidence record whose canonical bytes match its reference."""
        import hashlib

        import rfc8785

        canonical = rfc8785.dumps(evidence)
        expected = "sha256:" + hashlib.sha256(canonical).hexdigest()
        if evidence_ref != expected:
            raise ValueError("evidence reference does not match canonical evidence")
        self._root.mkdir(parents=True, exist_ok=True)
        evidence_dir = self._root.parent / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        path = evidence_dir / f"{expected.removeprefix('sha256:')}.json"
        path.write_bytes(canonical)
