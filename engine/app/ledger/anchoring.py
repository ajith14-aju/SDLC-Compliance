"""Ledger anchoring interfaces and Tier 0/RFC 3161 implementations."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import rfc8785

from app.json_types import JsonObject
from app.ledger.locking import exclusive_file_lock


class AnchorVerificationError(ValueError):
    """Raised when an external or local anchor cannot be matched to the ledger."""


@dataclass(frozen=True)
class LedgerTip:
    """Sequence and hash pair supplied to an anchor verifier."""

    sequence: int
    entry_hash: str


class AnchorProvider(Protocol):
    """Publish and verify independent checkpoints of a ledger."""

    def publish(self, sequence: int, entry_hash: str) -> None:
        """Publish the given signed-ledger tip."""

    def verify(self, entries: tuple[LedgerTip, ...]) -> None:
        """Require every retained anchor to match its ledger entry."""


class LocalTimestampAnchor:
    """NOT FOR PRODUCTION: weak local timestamp log for Tier 0 verification."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self, path: Path) -> None:
        self._path = path

    def publish(self, sequence: int, entry_hash: str) -> None:
        """Append a local anchor record; this file is not an independent trust root."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        record: JsonObject = {
            "warning": self.WARNING,
            "sequence": sequence,
            "entry_hash": entry_hash,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        with exclusive_file_lock(self._path):
            with self._path.open("ab") as anchor_file:
                anchor_file.write(rfc8785.dumps(record) + b"\n")
                anchor_file.flush()
                os.fsync(anchor_file.fileno())

    def verify(self, entries: tuple[LedgerTip, ...]) -> None:
        """Detect truncation or changed ledger entries after a local checkpoint."""
        if not self._path.exists():
            return
        by_sequence = {entry.sequence: entry.entry_hash for entry in entries}
        prior_sequence = 0
        for line_number, raw_line in enumerate(self._path.read_bytes().splitlines(), start=1):
            try:
                record = json.loads(raw_line)
                if not isinstance(record, dict) or record.get("warning") != self.WARNING:
                    raise AnchorVerificationError("invalid local anchor record")
                sequence = record["sequence"]
                entry_hash = record["entry_hash"]
                if not isinstance(sequence, int) or sequence <= prior_sequence:
                    raise AnchorVerificationError("local anchor sequence is not increasing")
                if not isinstance(entry_hash, str) or by_sequence.get(sequence) != entry_hash:
                    raise AnchorVerificationError(
                        f"ledger does not match local anchor at sequence {sequence}"
                    )
                prior_sequence = sequence
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                raise AnchorVerificationError(
                    f"local anchor verification failed at line {line_number}"
                ) from error


class RFC3161Client(Protocol):
    """Verified RFC 3161 timestamp client supplied by the deployment."""

    def request_timestamp(self, message_imprint: bytes) -> bytes:
        """Request a timestamp token for a SHA-256 message imprint."""

    def verify_timestamp(self, message_imprint: bytes, token: bytes) -> bool:
        """Verify the token signature, certificate chain, and message imprint."""


class RFC3161AnchorProvider:
    """Persist RFC 3161 tokens and revalidate them against ledger entries."""

    def __init__(self, path: Path, client: RFC3161Client) -> None:
        self._path = path
        self._client = client

    def publish(self, sequence: int, entry_hash: str) -> None:
        """Request and persist a verified timestamp token for an entry hash."""
        imprint = bytes.fromhex(entry_hash)
        token = self._client.request_timestamp(imprint)
        if not self._client.verify_timestamp(imprint, token):
            raise AnchorVerificationError("timestamp authority returned an invalid token")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        record: JsonObject = {
            "sequence": sequence,
            "entry_hash": entry_hash,
            "token": base64.b64encode(token).decode("ascii"),
        }
        with exclusive_file_lock(self._path):
            with self._path.open("ab") as anchor_file:
                anchor_file.write(rfc8785.dumps(record) + b"\n")
                anchor_file.flush()
                os.fsync(anchor_file.fileno())

    def verify(self, entries: tuple[LedgerTip, ...]) -> None:
        """Verify each stored timestamp token against the corresponding ledger hash."""
        if not self._path.exists():
            return
        by_sequence = {entry.sequence: entry.entry_hash for entry in entries}
        prior_sequence = 0
        for line_number, raw_line in enumerate(self._path.read_bytes().splitlines(), start=1):
            try:
                record = json.loads(raw_line)
                if not isinstance(record, dict):
                    raise AnchorVerificationError("RFC 3161 anchor must be an object")
                sequence = record["sequence"]
                entry_hash = record["entry_hash"]
                if not isinstance(sequence, int) or sequence <= prior_sequence:
                    raise AnchorVerificationError("RFC 3161 anchor sequence is not increasing")
                if not isinstance(entry_hash, str) or by_sequence.get(sequence) != entry_hash:
                    raise AnchorVerificationError(
                        f"ledger does not match RFC 3161 anchor at sequence {sequence}"
                    )
                token = base64.b64decode(record["token"], validate=True)
                imprint = bytes.fromhex(entry_hash)
                if not self._client.verify_timestamp(imprint, token):
                    raise AnchorVerificationError("RFC 3161 timestamp token is invalid")
                prior_sequence = sequence
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                raise AnchorVerificationError(
                    f"RFC 3161 anchor verification failed at line {line_number}"
                ) from error
