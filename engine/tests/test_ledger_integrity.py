"""Ledger integrity, anchoring, retention, and recording contract tests. @req REQ-024"""

from __future__ import annotations

import base64
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest
import rfc8785
from app.ledger.anchoring import (
    LocalTimestampAnchor,
    RFC3161AnchorProvider,
)
from app.ledger.hashchain import (
    GENESIS_HASH,
    HashChainLedger,
    JsonlLedger,
    LedgerVerificationError,
)
from app.ledger.recording import (
    CouncilRecorder,
    DecisionProvenance,
    HighLevelRecorder,
)
from app.ledger.signing import LocalDevSigner, VaultTransitSigner, load_local_keyring
from app.ledger.worm import (
    LocalJsonlStorage,
    MinIOLedgerSink,
    S3ComplianceLedgerSink,
)
from cryptography.hazmat.primitives import serialization

TIMESTAMP = "2026-12-02T10:00:00+00:00"


def new_ledger(
    tmp_path: Path, *, segment_size: int = 100
) -> tuple[JsonlLedger, LocalDevSigner, Path]:
    """Create an isolated Tier 0 ledger and its signer."""
    root = tmp_path / "ledger"
    signer = LocalDevSigner(root / "signing-key.json")
    ledger = JsonlLedger(root / "events.jsonl", signer, segment_size=segment_size)
    return ledger, signer, root


def append_events(ledger: JsonlLedger, count: int) -> None:
    """Append deterministic test events."""
    for sequence in range(1, count + 1):
        ledger.append(
            "decision",
            {"decision": f"d-{sequence}"},
            TIMESTAMP,
            actor="principal:tester",
            reasoning=f"reason-{sequence}",
        )


def test_entry_shape_hash_and_signature_follow_v2_contract(tmp_path: Path) -> None:
    ledger, signer, root = new_ledger(tmp_path)
    ledger.append("decision", {"result": "pass"}, TIMESTAMP, actor="principal:7", reasoning="rule")

    entry = json.loads((root / "events.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert {
        "seq",
        "ts",
        "actor",
        "payload",
        "reasoning",
        "prev_hash",
        "hash",
        "signature",
        "key_id",
    }.issubset(entry)
    body = {
        "seq": entry["seq"],
        "ts": entry["ts"],
        "actor": entry["actor"],
        "payload": entry["payload"],
        "reasoning": entry["reasoning"],
    }
    expected_hash = hashlib.sha256(bytes.fromhex(GENESIS_HASH) + rfc8785.dumps(body)).hexdigest()
    assert entry["prev_hash"] == GENESIS_HASH
    assert entry["hash"] == expected_hash
    assert entry["key_id"] == signer.key_id
    assert LocalDevSigner.verify(
        bytes.fromhex(expected_hash),
        base64.b64decode(entry["signature"]),
        signer.public_key,
    )
    assert ledger.verify() == 1


def test_tampering_with_every_byte_in_entry_fails_from_that_sequence(tmp_path: Path) -> None:
    ledger, _, root = new_ledger(tmp_path)
    append_events(ledger, 3)
    path = root / "events.jsonl"
    original = path.read_bytes()
    lines = original.splitlines(keepends=True)
    target = lines[1][:-1]

    for offset in range(len(target)):
        altered = bytearray(target)
        altered[offset] ^= 1
        lines[1] = bytes(altered) + b"\n"
        path.write_bytes(b"".join(lines))
        with pytest.raises(LedgerVerificationError, match="sequence 2"):
            ledger.verify(from_seq=2, to_seq=3)
    path.write_bytes(original)
    assert ledger.verify(from_seq=2, to_seq=3) == 2


def test_truncation_after_external_checkpoint_is_detected(tmp_path: Path) -> None:
    ledger, _, root = new_ledger(tmp_path)
    append_events(ledger, 3)
    path = root / "events.jsonl"
    path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:-1]))

    with pytest.raises(LedgerVerificationError, match="anchor"):
        ledger.verify()


def test_local_key_rotation_keeps_old_signatures_verifiable(tmp_path: Path) -> None:
    ledger, signer, root = new_ledger(tmp_path)
    old_key_id = signer.key_id
    ledger.append("action", {"step": 1}, TIMESTAMP)
    new_key_id = signer.rotate()
    ledger.append("action", {"step": 2}, TIMESTAMP)

    assert old_key_id != new_key_id
    keyring = load_local_keyring(root / "signing-key.keyring.json")
    verifier = JsonlLedger(root / "events.jsonl")
    assert verifier.verify(keyring) == 2


def test_concurrent_appends_produce_one_linear_chain(tmp_path: Path) -> None:
    ledger, _, root = new_ledger(tmp_path)

    def append_one(number: int) -> str:
        return ledger.append(
            "action",
            {"worker": number},
            TIMESTAMP,
            actor=f"principal:{number}",
            reasoning="concurrent append",
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        hashes = list(executor.map(append_one, range(32)))

    assert len(set(hashes)) == 32
    assert ledger.verify() == 32
    records = [
        json.loads(line)
        for line in (root / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [entry["seq"] for entry in records] == list(range(1, 33))
    assert all(
        current["prev_hash"] == previous["hash"]
        for previous, current in zip(records, records[1:], strict=False)
    )


def test_local_segments_are_sealed_and_chain_remains_verifiable(tmp_path: Path) -> None:
    ledger, _, root = new_ledger(tmp_path, segment_size=2)
    append_events(ledger, 3)
    segments = root / "events.jsonl.segments"

    assert len(list(segments.glob("*.jsonl"))) == 1
    assert (root / "events.jsonl").stat().st_size > 0
    assert ledger.verify() == 3
    ledger.seal()
    assert len(list(segments.glob("*.jsonl"))) == 2
    assert ledger.verify() == 3


class FakeVaultTransit:
    """In-memory Vault client test double retaining versioned Ed25519 keys."""

    def __init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self._private_key = Ed25519PrivateKey.generate()

    def sign(self, key_name: str, key_version: int, payload: bytes) -> bytes:
        del key_name
        assert key_version == 1
        return self._private_key.sign(payload)

    def public_key(self, key_name: str, key_version: int) -> bytes:
        del key_name
        assert key_version == 1
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


def test_vault_transit_signer_uses_key_id_and_resolves_public_key(tmp_path: Path) -> None:
    client = FakeVaultTransit()
    signer = VaultTransitSigner(client, "governance-ledger", 1)
    ledger = JsonlLedger(tmp_path / "vault.jsonl", signer)
    ledger.append("decision", {"decision": "pass"}, TIMESTAMP)

    assert signer.key_id == "vault-transit:governance-ledger:v1"
    assert ledger.verify() == 1


class FakeTimestampAuthority:
    """Deterministic TSA test double that binds tokens to the exact imprint."""

    def request_timestamp(self, message_imprint: bytes) -> bytes:
        return b"tsa-token:" + message_imprint

    def verify_timestamp(self, message_imprint: bytes, token: bytes) -> bool:
        return token == b"tsa-token:" + message_imprint


def test_rfc3161_adapter_verifies_tokens_and_hash_binding(tmp_path: Path) -> None:
    signer = LocalDevSigner(tmp_path / "tsa-key.json")
    anchor_path = tmp_path / "tsa-anchors.jsonl"
    anchor = RFC3161AnchorProvider(anchor_path, FakeTimestampAuthority())
    ledger = HashChainLedger(
        LocalJsonlStorage(tmp_path / "tsa-ledger.jsonl"),
        signer,
        anchor_provider=anchor,
        anchor_interval=1,
    )
    ledger.append("decision", {"decision": "pass"}, TIMESTAMP)

    assert ledger.verify() == 1
    anchor_bytes = anchor_path.read_bytes()
    anchor_path.write_bytes(anchor_bytes.replace(b'"entry_hash":"', b'"entry_hash":"f', 1))
    with pytest.raises(LedgerVerificationError, match="anchor"):
        ledger.verify()


class FakeObjectLockClient:
    """Conditional immutable-object test double for S3-compatible sinks."""

    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.retention: dict[tuple[str, str], tuple[datetime, str]] = {}

    def put_if_absent(
        self,
        bucket: str,
        key: str,
        body: bytes,
        *,
        retain_until: datetime,
        mode: str,
    ) -> bool:
        identity = (bucket, key)
        if identity in self.objects:
            return False
        self.objects[identity] = body
        self.retention[identity] = (retain_until, mode)
        return True

    def list_keys(self, bucket: str, prefix: str) -> tuple[str, ...]:
        return tuple(
            sorted(
                key
                for found_bucket, key in self.objects
                if found_bucket == bucket and key.startswith(prefix)
            )
        )

    def get_bytes(self, bucket: str, key: str) -> bytes:
        return self.objects[(bucket, key)]


@pytest.mark.parametrize("sink_type", [MinIOLedgerSink, S3ComplianceLedgerSink])
def test_object_lock_sinks_use_compliance_retention(
    tmp_path: Path, sink_type: type[MinIOLedgerSink] | type[S3ComplianceLedgerSink]
) -> None:
    client = FakeObjectLockClient()
    signer = LocalDevSigner(tmp_path / f"{sink_type.__name__}.json")
    sink = sink_type(client, "audit", "project", signer, retention_days=30)
    sink.append("decision", {"decision": "pass"}, TIMESTAMP)

    assert sink.verify() == 1
    assert len(client.objects) == 1
    retained_until, mode = next(iter(client.retention.values()))
    assert mode == "COMPLIANCE"
    assert retained_until > datetime.now(UTC)


def test_two_tier_recorders_and_required_reproducibility_metadata(tmp_path: Path) -> None:
    ledger, _, root = new_ledger(tmp_path)
    provenance = DecisionProvenance(
        model_version="private-model-2.1",
        prompt_hash="sha256:" + "a" * 64,
        tool_versions={"scanner": "1.2.3"},
        input_hashes={"requirements": "sha256:" + "b" * 64},
    )
    council = CouncilRecorder(ledger, "security", "principal:agent-7")
    council.record_action(
        "challenge",
        {"finding_id": "f-1"},
        "The evidence does not establish impact.",
        TIMESTAMP,
    )
    council.record_decision(
        "needs-review",
        {"finding_id": "f-1"},
        "Independent evidence is required.",
        provenance,
        TIMESTAMP,
    )
    HighLevelRecorder(ledger).record_final_decision(
        "run-1",
        "principal:orchestrator",
        "human-review",
        "A finding remains unverified.",
        provenance,
        TIMESTAMP,
    )

    entries = [
        json.loads(line)
        for line in (root / "events.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [entry["payload"]["event_type"] for entry in entries] == [
        "council_action",
        "council_decision",
        "final_decision",
    ]
    assert entries[1]["payload"]["data"]["provenance"]["model_version"] == "private-model-2.1"
    assert "Independent evidence is required." in entries[1]["reasoning"]
    assert "Independent evidence is required." not in entries[2]["reasoning"]
    assert ledger.verify() == 3


def test_local_anchor_is_explicitly_not_for_production(tmp_path: Path) -> None:
    anchor = LocalTimestampAnchor(tmp_path / "weak-anchor.jsonl")
    anchor.publish(1, "a" * 64)
    assert "NOT FOR PRODUCTION" in (tmp_path / "weak-anchor.jsonl").read_text()
