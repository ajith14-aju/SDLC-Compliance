"""Signed evidence bundles assembled from blackboard versions and ledger entries. @req REQ-008"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from datetime import datetime
from typing import Literal, Self

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.json_types import JsonValue, validate_json_value
from app.ledger.hashchain import HashChainLedger, VerifiedLedgerEntry
from app.ledger.signing import LocalDevSigner, Signer
from app.memory.repository import BlackboardStore
from app.memory.versioning import VersionPrunedError, canonical_version_hash

EvidenceStage = Literal[
    "requirements",
    "design",
    "code",
    "tests",
    "scans",
    "approvals",
    "release",
]
StageStatus = Literal["verified", "missing", "unlinked"]

_STAGE_ORDER: tuple[EvidenceStage, ...] = (
    "requirements",
    "design",
    "code",
    "tests",
    "scans",
    "approvals",
    "release",
)
_STAGE_STATE_KEYS: dict[EvidenceStage, str] = {
    "requirements": "requirements",
    "design": "designs",
    "code": "code_reviews",
    "tests": "test_results",
    "scans": "scan_results",
    "approvals": "approvals",
    "release": "release_reports",
}


class EvidenceBundleIntegrityError(ValueError):
    """Raised when a blackboard citation disagrees with its verified ledger entry."""


class EvidenceBundleExportError(ValueError):
    """Raised when a bundle is incomplete or its signature is not verifiable."""


class EvidenceStageSelection(BaseModel):
    """Select one immutable central-blackboard version for an SDLC stage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stage: EvidenceStage
    version_number: int = Field(ge=1)


class EvidenceBundleRequest(BaseModel):
    """Validated request for the seven-stage Requirement-to-Release bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    engagement_id: str = Field(min_length=1, max_length=200)
    generated_at: datetime
    stage_selections: tuple[EvidenceStageSelection, ...] = ()

    @model_validator(mode="after")
    def requires_unique_stage_selections(self) -> Self:
        if self.generated_at.tzinfo is None or self.generated_at.utcoffset() is None:
            raise ValueError("bundle timestamp must include a timezone")
        stages = [selection.stage for selection in self.stage_selections]
        if len(stages) != len(set(stages)):
            raise ValueError("only one blackboard version may be selected per stage")
        return self


class EvidenceBundleStage(BaseModel):
    """One SDLC stage's data, central version, evidence pointers, and verification state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stage: EvidenceStage
    state_key: str
    status: StageStatus
    version_number: int | None = None
    ledger_ref: str | None = None
    ledger_sequence: int | None = None
    ledger_record_base64: str | None = None
    content_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    central_state_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    data: JsonValue = None
    source_evidence_refs: tuple[str, ...] = ()
    detail: str = Field(min_length=1)

    @model_validator(mode="after")
    def validates_link_state(self) -> Self:
        if self.status == "verified" and (
            self.version_number is None
            or self.ledger_ref is None
            or self.ledger_sequence is None
            or self.ledger_record_base64 is None
            or self.content_sha256 is None
            or self.central_state_sha256 is None
        ):
            raise ValueError("verified stage requires version, ledger, and content hashes")
        return self


class EvidenceBundle(BaseModel):
    """Seven-stage signed evidence manifest with no compliance conclusion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str
    generated_at: datetime
    stages: tuple[EvidenceBundleStage, ...] = Field(min_length=7, max_length=7)
    complete: bool
    bundle_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    signer_key_id: str = Field(min_length=1)
    signature_base64: str = Field(min_length=1)
    tier_warning: str | None = None

    @model_validator(mode="after")
    def validates_stage_order_and_completeness(self) -> Self:
        if tuple(stage.stage for stage in self.stages) != _STAGE_ORDER:
            raise ValueError("bundle stages must use the fixed Requirement-to-Release order")
        expected_complete = all(stage.status == "verified" for stage in self.stages)
        if self.complete != expected_complete:
            raise ValueError("bundle completeness must match stage verification results")
        return self


class EvidenceBundleBuilder:
    """Verify source versions and ledger links before producing a signed manifest."""

    def __init__(
        self,
        blackboard: BlackboardStore,
        ledger: HashChainLedger,
        signer: Signer,
        trusted_ledger_keys: bytes | Mapping[str, bytes],
    ) -> None:
        self._blackboard = blackboard
        self._ledger = ledger
        self._signer = signer
        self._trusted_ledger_keys = trusted_ledger_keys

    def build(self, request: EvidenceBundleRequest) -> EvidenceBundle:
        """Assemble all seven stage records and fail on any broken ledger citation."""
        entries = self._ledger.read_verified_entries(self._trusted_ledger_keys)
        entries_by_hash = {entry.entry_hash: entry for entry in entries}
        selections = {selection.stage: selection for selection in request.stage_selections}
        stages = tuple(
            self._build_stage(stage, selections.get(stage), entries_by_hash)
            for stage in _STAGE_ORDER
        )
        complete = all(stage.status == "verified" for stage in stages)
        warnings = tuple(
            dict.fromkeys(
                warning
                for component in (self._blackboard, self._ledger, self._signer)
                if isinstance((warning := getattr(component, "WARNING", None)), str)
            )
        )
        tier_warning = "; ".join(warnings) if warnings else None
        manifest = _manifest_payload(
            request.engagement_id,
            request.generated_at,
            stages,
            self._signer.key_id,
            tier_warning,
        )
        bundle_sha256 = hashlib.sha256(rfc8785.dumps(validate_json_value(manifest))).hexdigest()
        signature = base64.b64encode(self._signer.sign(bytes.fromhex(bundle_sha256))).decode(
            "ascii"
        )
        return EvidenceBundle(
            engagement_id=request.engagement_id,
            generated_at=request.generated_at,
            stages=stages,
            complete=complete,
            bundle_sha256=bundle_sha256,
            signer_key_id=self._signer.key_id,
            signature_base64=signature,
            tier_warning=tier_warning,
        )

    def _build_stage(
        self,
        stage: EvidenceStage,
        selection: EvidenceStageSelection | None,
        entries_by_hash: Mapping[str, VerifiedLedgerEntry],
    ) -> EvidenceBundleStage:
        state_key = _STAGE_STATE_KEYS[stage]
        if selection is None:
            return EvidenceBundleStage(
                stage=stage,
                state_key=state_key,
                status="missing",
                detail="no central-blackboard version was selected for this stage",
            )
        try:
            version = self._blackboard.get_central_version(selection.version_number)
        except VersionPrunedError:
            return EvidenceBundleStage(
                stage=stage,
                state_key=state_key,
                status="missing",
                version_number=selection.version_number,
                detail="selected central-blackboard version is unavailable or pruned",
            )
        if state_key not in version.state:
            return EvidenceBundleStage(
                stage=stage,
                state_key=state_key,
                status="missing",
                version_number=version.version_number,
                detail=f"selected blackboard version has no {state_key!r} stage data",
            )
        stage_data = version.state[state_key]
        stage_hash = hashlib.sha256(rfc8785.dumps(stage_data)).hexdigest()
        state_hash = hashlib.sha256(rfc8785.dumps(version.state)).hexdigest()
        if version.ledger_ref is None:
            return EvidenceBundleStage(
                stage=stage,
                state_key=state_key,
                status="unlinked",
                version_number=version.version_number,
                content_sha256=stage_hash,
                central_state_sha256=state_hash,
                data=stage_data,
                source_evidence_refs=version.evidence,
                detail="blackboard version has no ledger reference",
            )
        ledger_ref = version.ledger_ref
        if len(ledger_ref) != 64 or any(
            character not in "0123456789abcdef" for character in ledger_ref
        ):
            raise EvidenceBundleIntegrityError(
                f"blackboard version {version.version_number} has a malformed ledger reference"
            )
        entry = entries_by_hash.get(ledger_ref)
        if entry is None:
            raise EvidenceBundleIntegrityError(
                f"blackboard version {version.version_number} references no verified ledger entry"
            )
        sequence = entry.sequence
        record = json.loads(entry.canonical_record)
        if not isinstance(record, dict):
            raise EvidenceBundleIntegrityError("verified ledger record is not an object")
        payload = record.get("payload")
        if (
            not isinstance(payload, dict)
            or payload.get("event_type") != "blackboard.central_version"
        ):
            raise EvidenceBundleIntegrityError(
                "ledger entry for blackboard version "
                f"{version.version_number} has the wrong event type"
            )
        ledger_data = payload.get("data")
        if not isinstance(ledger_data, dict):
            raise EvidenceBundleIntegrityError("blackboard ledger event data is malformed")
        if (
            ledger_data.get("namespace_id") != version.namespace_id
            or ledger_data.get("version_number") != version.version_number
            or ledger_data.get("actor_id") != version.actor_id
            or ledger_data.get("state_sha256") != state_hash
            or ledger_data.get("version_sha256")
            != canonical_version_hash(
                namespace_id=version.namespace_id,
                version_number=version.version_number,
                council_id=version.council_id,
                actor_id=version.actor_id,
                reason=version.reason,
                evidence=version.evidence,
                changes=version.changes,
                state=version.state,
            )
            or record.get("actor") != version.actor_id
        ):
            raise EvidenceBundleIntegrityError(
                f"blackboard version {version.version_number} does not match its ledger record"
            )
        return EvidenceBundleStage(
            stage=stage,
            state_key=state_key,
            status="verified",
            version_number=version.version_number,
            ledger_ref=ledger_ref,
            ledger_sequence=sequence,
            ledger_record_base64=base64.b64encode(entry.canonical_record).decode("ascii"),
            content_sha256=stage_hash,
            central_state_sha256=state_hash,
            data=stage_data,
            source_evidence_refs=version.evidence,
            detail="central version and signed ledger entry are hash-linked and verified",
        )


def verify_evidence_bundle(
    bundle: EvidenceBundle,
    trusted_public_key: bytes,
    *,
    require_complete: bool = True,
) -> bool:
    """Verify the manifest digest and Ed25519 signature with the supplied trusted key."""
    manifest = _manifest_payload(
        bundle.engagement_id,
        bundle.generated_at,
        bundle.stages,
        bundle.signer_key_id,
        bundle.tier_warning,
    )
    expected_hash = hashlib.sha256(rfc8785.dumps(validate_json_value(manifest))).hexdigest()
    if expected_hash != bundle.bundle_sha256 or (require_complete and not bundle.complete):
        return False
    try:
        signature = base64.b64decode(bundle.signature_base64, validate=True)
    except (ValueError, binascii.Error):
        return False
    return LocalDevSigner.verify(bytes.fromhex(expected_hash), signature, trusted_public_key)


def export_evidence_bundle(
    bundle: EvidenceBundle,
    trusted_public_key: bytes,
) -> dict[str, object]:
    """Return a complete, signature-verified bundle; reject unverifiable manifests."""
    if not bundle.complete:
        raise EvidenceBundleExportError("cannot export an incomplete evidence bundle")
    if not verify_evidence_bundle(bundle, trusted_public_key):
        raise EvidenceBundleExportError("bundle signature or manifest hash verification failed")
    return bundle.model_dump(mode="json")


def _manifest_payload(
    engagement_id: str,
    generated_at: datetime,
    stages: tuple[EvidenceBundleStage, ...],
    signer_key_id: str,
    tier_warning: str | None,
) -> dict[str, object]:
    return {
        "engagement_id": engagement_id,
        "generated_at": generated_at.isoformat(),
        "stages": [stage.model_dump(mode="json") for stage in stages],
        "signer_key_id": signer_key_id,
        "tier_warning": tier_warning,
    }
