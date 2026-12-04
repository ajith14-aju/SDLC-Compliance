"""RFC 8785, SHA-256, Ed25519 ledger implementation. @req REQ-024"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import rfc8785

from app.json_types import JsonObject
from app.ledger.anchoring import AnchorProvider, LedgerTip, LocalTimestampAnchor
from app.ledger.signing import LocalDevSigner, Signer
from app.ledger.worm import LedgerStorage, LocalJsonlStorage

GENESIS_HASH = "0" * 64


class LedgerVerificationError(ValueError):
    """Raised when an entry, signature, chain link, range, or anchor is invalid."""


class AnchorPublicationError(RuntimeError):
    """Raised if the entry committed but its scheduled external anchor failed."""


@dataclass(frozen=True)
class VerifiedLedgerEntry:
    """Canonical ledger record returned only after chain and signature verification."""

    sequence: int
    entry_hash: str
    canonical_record: bytes


class LedgerSink(Protocol):
    """Append-only ledger API shared by all storage tiers."""

    def append(
        self,
        event_type: str,
        data: JsonObject,
        timestamp: str,
        *,
        actor: str = "system",
        reasoning: str = "",
    ) -> str:
        """Append one event and return its entry hash."""

    def verify(
        self,
        trusted_public_key: bytes | Mapping[str, bytes] | None = None,
        *,
        from_seq: int = 1,
        to_seq: int | None = None,
    ) -> int:
        """Verify the complete chain and return the selected range's entry count."""


class HashChainLedger(LedgerSink):
    """Hash-chain/signature engine composed with a Tier 0 or Object Lock store."""

    def __init__(
        self,
        storage: LedgerStorage,
        signer: Signer | None,
        *,
        anchor_provider: AnchorProvider | None = None,
        anchor_interval: int = 1,
        segment_size: int = 100,
    ) -> None:
        if anchor_interval < 1 or segment_size < 1:
            raise ValueError("anchor interval and segment size must be positive")
        self._storage = storage
        self._signer = signer
        self._anchor_provider = anchor_provider
        self._anchor_interval = anchor_interval
        self._segment_size = segment_size

    def append(
        self,
        event_type: str,
        data: JsonObject,
        timestamp: str,
        *,
        actor: str = "system",
        reasoning: str = "",
    ) -> str:
        """Append, sign and optionally anchor a canonical event."""
        if self._signer is None:
            raise RuntimeError("ledger append requires a signer")
        if not event_type.strip() or not actor.strip():
            raise ValueError("event type and actor must be non-empty")
        if not isinstance(reasoning, str):
            raise ValueError("reasoning must be a string")
        _validate_timestamp(timestamp)
        if not isinstance(data, dict):
            raise ValueError("ledger event data must be an object")

        payload: JsonObject = {"event_type": event_type, "data": data}
        rfc8785.dumps(payload)
        with self._storage.exclusive():
            for _ in range(64):
                entries = self._storage.read_entries()
                verified = self._verify_records(entries, None)
                previous_hash = verified[-1].entry_hash if verified else GENESIS_HASH
                sequence = len(verified) + 1
                body: JsonObject = {
                    "seq": sequence,
                    "ts": timestamp,
                    "actor": actor,
                    "payload": payload,
                    "reasoning": reasoning,
                }
                canonical_payload = rfc8785.dumps(body)
                entry_hash = hashlib.sha256(
                    bytes.fromhex(previous_hash) + canonical_payload
                ).hexdigest()
                signature = self._signer.sign(bytes.fromhex(entry_hash))
                entry: JsonObject = {
                    **body,
                    "prev_hash": previous_hash,
                    "hash": entry_hash,
                    "signature": base64.b64encode(signature).decode("ascii"),
                    "key_id": self._signer.key_id,
                }
                warning = getattr(self._storage, "WARNING", None)
                if isinstance(warning, str):
                    entry["warning"] = warning
                encoded = rfc8785.dumps(entry)
                if not self._storage.append_entry(sequence, encoded):
                    continue
                if self._anchor_provider is not None and sequence % self._anchor_interval == 0:
                    try:
                        self._anchor_provider.publish(sequence, entry_hash)
                    except (OSError, ValueError, RuntimeError) as error:
                        raise AnchorPublicationError(
                            f"entry {sequence} committed but its anchor publication failed"
                        ) from error
                if sequence % self._segment_size == 0:
                    self._storage.seal()
                return entry_hash
        raise RuntimeError("could not append after repeated concurrent sequence conflicts")

    def verify(
        self,
        trusted_public_key: bytes | Mapping[str, bytes] | None = None,
        *,
        from_seq: int = 1,
        to_seq: int | None = None,
    ) -> int:
        """Verify the whole chain before reporting whether a selected range is valid."""
        if from_seq < 1 or (to_seq is not None and to_seq < from_seq):
            raise LedgerVerificationError("invalid verification range")
        with self._storage.exclusive():
            entries = self._verify_records(self._storage.read_entries(), trusted_public_key)
            if self._anchor_provider is not None:
                try:
                    self._anchor_provider.verify(entries)
                except (OSError, ValueError, RuntimeError) as error:
                    raise LedgerVerificationError(f"anchor verification failed: {error}") from error
            last_sequence = len(entries)
            if last_sequence == 0 and to_seq is None and from_seq == 1:
                return 0
            final_sequence = last_sequence if to_seq is None else to_seq
            if final_sequence > last_sequence:
                raise LedgerVerificationError(
                    f"verification range ends at {final_sequence}, ledger ends at {last_sequence}"
                )
            if from_seq > final_sequence:
                raise LedgerVerificationError("verification range contains no ledger entries")
            return final_sequence - from_seq + 1

    def read_verified_entries(
        self,
        trusted_public_key: bytes | Mapping[str, bytes] | None = None,
    ) -> tuple[VerifiedLedgerEntry, ...]:
        """Return canonical records only after verifying the complete signed chain."""
        with self._storage.exclusive():
            records = self._storage.read_entries()
            tips = self._verify_records(records, trusted_public_key)
            if self._anchor_provider is not None:
                try:
                    self._anchor_provider.verify(tips)
                except (OSError, ValueError, RuntimeError) as error:
                    raise LedgerVerificationError(f"anchor verification failed: {error}") from error
            return tuple(
                VerifiedLedgerEntry(
                    sequence=tip.sequence,
                    entry_hash=tip.entry_hash,
                    canonical_record=record[:-1],
                )
                for tip, record in zip(tips, records, strict=True)
            )

    def anchor_latest(self) -> LedgerTip | None:
        """Publish the current tip explicitly, for deployments with periodic schedules."""
        if self._anchor_provider is None:
            raise RuntimeError("no anchor provider is configured")
        with self._storage.exclusive():
            entries = self._verify_records(self._storage.read_entries(), None)
            if not entries:
                return None
            tip = entries[-1]
            self._anchor_provider.publish(tip.sequence, tip.entry_hash)
            return tip

    def seal(self) -> None:
        """Verify then seal the current local segment if the sink supports it."""
        with self._storage.exclusive():
            self._verify_records(self._storage.read_entries(), None)
            self._storage.seal()

    def _verify_records(
        self,
        records: tuple[bytes, ...],
        trusted_public_key: bytes | Mapping[str, bytes] | None,
    ) -> tuple[LedgerTip, ...]:
        verified: list[LedgerTip] = []
        expected_previous = GENESIS_HASH
        for expected_sequence, raw_record in enumerate(records, start=1):
            if not raw_record.endswith(b"\n"):
                raise LedgerVerificationError(
                    f"ledger entry {expected_sequence} is not newline-terminated"
                )
            line = raw_record[:-1]
            try:
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    raise LedgerVerificationError("ledger entry must be an object")
                if "seq" not in entry:
                    expected_previous = self._verify_legacy_entry(
                        entry,
                        expected_previous,
                        expected_sequence,
                        trusted_public_key,
                    )
                else:
                    expected_previous = self._verify_v2_entry(
                        entry,
                        expected_previous,
                        expected_sequence,
                        trusted_public_key,
                        line,
                    )
                verified.append(LedgerTip(expected_sequence, expected_previous))
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
                raise LedgerVerificationError(
                    f"ledger verification failed at sequence {expected_sequence}: {error}"
                ) from error
        return tuple(verified)

    def _verify_v2_entry(
        self,
        entry: dict[str, Any],
        expected_previous: str,
        expected_sequence: int,
        trusted_public_key: bytes | Mapping[str, bytes] | None,
        raw_line: bytes,
    ) -> str:
        required = {
            "seq",
            "ts",
            "actor",
            "payload",
            "reasoning",
            "prev_hash",
            "hash",
            "signature",
            "key_id",
        }
        allowed = required | {"warning"}
        if not required.issubset(entry) or set(entry) - allowed:
            raise LedgerVerificationError("entry fields do not match the ledger schema")
        if entry["seq"] != expected_sequence:
            raise LedgerVerificationError("invalid sequence (entry reordered or deleted)")
        if isinstance(entry["seq"], bool) or not isinstance(entry["seq"], int):
            raise LedgerVerificationError("sequence must be an integer")
        if entry["prev_hash"] != expected_previous:
            raise LedgerVerificationError("invalid previous hash")
        if not isinstance(entry["actor"], str) or not entry["actor"]:
            raise LedgerVerificationError("entry actor is missing")
        if not isinstance(entry["reasoning"], str):
            raise LedgerVerificationError("entry reasoning must be text")
        _validate_timestamp(entry["ts"])
        if not isinstance(entry["payload"], dict):
            raise LedgerVerificationError("entry payload must be an object")
        if not isinstance(entry["hash"], str) or len(entry["hash"]) != 64:
            raise LedgerVerificationError("entry hash is malformed")
        try:
            previous_digest = bytes.fromhex(entry["prev_hash"])
            actual_hash = hashlib.sha256(
                previous_digest
                + rfc8785.dumps(
                    {
                        "seq": entry["seq"],
                        "ts": entry["ts"],
                        "actor": entry["actor"],
                        "payload": entry["payload"],
                        "reasoning": entry["reasoning"],
                    }
                )
            ).hexdigest()
            signature = base64.b64decode(entry["signature"], validate=True)
            key_id = entry["key_id"]
            if not isinstance(key_id, str) or not key_id:
                raise LedgerVerificationError("entry key id is missing")
            public_key = self._resolve_public_key(key_id, trusted_public_key)
        except (ValueError, TypeError) as error:
            raise LedgerVerificationError(
                "entry canonicalization or key resolution failed"
            ) from error
        if actual_hash != entry["hash"]:
            raise LedgerVerificationError("entry hash mismatch")
        if public_key is None:
            raise LedgerVerificationError(f"unknown signing key {key_id!r}")
        if not LocalDevSigner.verify(bytes.fromhex(actual_hash), signature, public_key):
            raise LedgerVerificationError("Ed25519 signature verification failed")
        warning = getattr(self._storage, "WARNING", None)
        if warning is not None and entry.get("warning") != warning:
            raise LedgerVerificationError("missing NOT FOR PRODUCTION marker")
        if rfc8785.dumps(entry) != raw_line:
            raise LedgerVerificationError("entry is not RFC 8785 canonical JSON")
        return actual_hash

    def _verify_legacy_entry(
        self,
        entry: dict[str, Any],
        expected_previous: str,
        expected_sequence: int,
        trusted_public_key: bytes | Mapping[str, bytes] | None,
    ) -> str:
        """Verify previously emitted skeleton entries during an upgrade."""
        if entry.get("warning") != "NOT FOR PRODUCTION":
            raise LedgerVerificationError("missing NOT FOR PRODUCTION marker")
        payload = entry["payload"]
        if not isinstance(payload, dict):
            raise LedgerVerificationError("legacy payload must be an object")
        if payload.get("sequence") != expected_sequence:
            raise LedgerVerificationError("invalid legacy sequence")
        if payload.get("previous_hash") != expected_previous:
            raise LedgerVerificationError("invalid legacy previous hash")
        canonical_payload = rfc8785.dumps(payload)
        payload_hash = hashlib.sha256(canonical_payload).hexdigest()
        if entry.get("payload_hash") != payload_hash:
            raise LedgerVerificationError("invalid legacy payload hash")
        public_key = base64.b64decode(entry["public_key"], validate=True)
        signature = base64.b64decode(entry["signature"], validate=True)
        trusted = False
        if isinstance(trusted_public_key, bytes):
            trusted = public_key == trusted_public_key
        elif isinstance(trusted_public_key, Mapping):
            trusted = public_key in trusted_public_key.values()
        elif self._signer is not None:
            local_key_id = LocalDevSigner._key_id_for(public_key)
            trusted = self._signer.public_key_for(local_key_id) == public_key
        if not trusted:
            raise LedgerVerificationError("untrusted legacy public key")
        if not LocalDevSigner.verify(canonical_payload, signature, public_key):
            raise LedgerVerificationError("invalid legacy Ed25519 signature")
        body = {
            "warning": entry["warning"],
            "payload": payload,
            "payload_hash": payload_hash,
            "public_key": entry["public_key"],
            "signature": entry["signature"],
        }
        actual_hash = hashlib.sha256(rfc8785.dumps(body)).hexdigest()
        if entry.get("entry_hash") != actual_hash:
            raise LedgerVerificationError("invalid legacy entry hash")
        return actual_hash

    def _resolve_public_key(
        self,
        key_id: str,
        trusted_public_key: bytes | Mapping[str, bytes] | None,
    ) -> bytes | None:
        if isinstance(trusted_public_key, Mapping):
            return trusted_public_key.get(key_id)
        if isinstance(trusted_public_key, bytes):
            return trusted_public_key
        if self._signer is None:
            return None
        return self._signer.public_key_for(key_id)


class JsonlLedger(HashChainLedger):
    """NOT FOR PRODUCTION: append-only JSONL with weak local anchors and sealed segments."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(
        self,
        ledger_path: Path,
        signer: Signer | None = None,
        *,
        anchor_provider: AnchorProvider | None = None,
        anchor_interval: int = 1,
        segment_size: int = 100,
    ) -> None:
        self._path = ledger_path
        storage = LocalJsonlStorage(ledger_path)
        anchor = anchor_provider or LocalTimestampAnchor(
            ledger_path.with_suffix(ledger_path.suffix + ".anchors.jsonl")
        )
        super().__init__(
            storage,
            signer,
            anchor_provider=anchor,
            anchor_interval=anchor_interval,
            segment_size=segment_size,
        )


def _validate_timestamp(timestamp: object) -> None:
    if not isinstance(timestamp, str) or not timestamp:
        raise ValueError("ledger timestamp must be non-empty ISO 8601 text")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("ledger timestamp must be valid ISO 8601") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("ledger timestamp must include a timezone")
