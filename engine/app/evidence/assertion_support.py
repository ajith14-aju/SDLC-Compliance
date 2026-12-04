"""Management assertion evidence map and independent auditor challenge. @req REQ-008"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Literal, Self

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.evidence.bundles import EvidenceBundle, EvidenceStage, verify_evidence_bundle
from app.json_types import validate_json_value
from app.ledger.signing import LocalDevSigner, Signer

AssertionEvidenceStatus = Literal["stage_data_verified", "stage_data_gaps"]
ChallengeSeverity = Literal["low", "medium", "high", "critical"]
_HASHED_REFERENCE = re.compile(r"^sha256:[a-f0-9]{64}$")


class ManagementAssertion(BaseModel):
    """A management-authored assertion and the evidence stages requested to support it."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    assertion_id: str = Field(min_length=1, max_length=100)
    assertion_text: str = Field(min_length=1, max_length=4000)
    evidence_stages: tuple[EvidenceStage, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def requires_distinct_evidence_stages(self) -> Self:
        if len(set(self.evidence_stages)) != len(self.evidence_stages):
            raise ValueError("assertion evidence stages must be unique")
        return self


class AssertionEvidenceMap(BaseModel):
    """Evidence availability for one assertion; it does not express an audit opinion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    assertion_id: str
    assertion_text: str
    status: AssertionEvidenceStatus
    referenced_stages: tuple[EvidenceStage, ...]
    verified_stage_hashes: tuple[str, ...] = ()
    gaps: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validates_evidence_status(self) -> Self:
        expected = "stage_data_verified" if not self.gaps else "stage_data_gaps"
        if self.status != expected:
            raise ValueError("assertion status must reflect evidence gaps")
        return self


class AuditorChallenge(BaseModel):
    """Evidence-backed issue raised by the independent bundle challenger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    challenge_type: Literal[
        "missing_stage",
        "unlinked_blackboard_version",
        "unhashed_source_reference",
    ]
    severity: ChallengeSeverity
    stage: EvidenceStage
    detail: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class AuditorChallengeReport(BaseModel):
    """Competitive auditor team's independent completeness challenge."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reviewer: Literal["independent_auditor_challenger"] = "independent_auditor_challenger"
    challenges: tuple[AuditorChallenge, ...] = ()
    human_review_required: bool

    @model_validator(mode="after")
    def derives_human_review_flag(self) -> Self:
        if self.human_review_required != bool(self.challenges):
            raise ValueError("human review flag must reflect auditor challenges")
        return self


class AssertionSupportReport(BaseModel):
    """CPA-facing evidence index for management assertions, not a compliance conclusion."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: Literal["Management Assertion Support Report"] = "Management Assertion Support Report"
    disclaimer: Literal[
        "This report organizes evidence references for management assertions; "
        "it does not establish that assertions are true. It is not an audit opinion, "
        "attestation, or claim of SOC 2 compliance."
    ] = (
        "This report organizes evidence references for management assertions; it does not "
        "establish that assertions are true. It is not an audit opinion, attestation, or "
        "claim of SOC 2 compliance."
    )
    engagement_id: str
    bundle_sha256: str
    evidence_maps: tuple[AssertionEvidenceMap, ...]
    auditor_challenge: AuditorChallengeReport
    report_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    signer_key_id: str = Field(min_length=1)
    signature_base64: str = Field(min_length=1)
    tier_warning: str | None = None


class AuditBundleCompetitiveCouncil:
    """Run deterministic completeness challenges from an independent auditor perspective."""

    def challenge(self, bundle: EvidenceBundle) -> AuditorChallengeReport:
        """Find missing, unlinked, or non-content-addressed bundle evidence."""
        findings: list[AuditorChallenge] = []
        bundle_ref = f"sha256:{bundle.bundle_sha256}"
        for stage in bundle.stages:
            if stage.status == "missing":
                severity: ChallengeSeverity = (
                    "critical" if stage.stage in ("approvals", "release") else "high"
                )
                findings.append(
                    AuditorChallenge(
                        challenge_type="missing_stage",
                        severity=severity,
                        stage=stage.stage,
                        detail=f"{stage.stage} evidence is missing: {stage.detail}",
                        evidence_refs=(bundle_ref,),
                    )
                )
                continue
            if stage.status == "unlinked":
                findings.append(
                    AuditorChallenge(
                        challenge_type="unlinked_blackboard_version",
                        severity="high",
                        stage=stage.stage,
                        detail="blackboard version is not linked to a verified ledger entry",
                        evidence_refs=(bundle_ref,),
                    )
                )
            unhashed_refs = tuple(
                reference
                for reference in stage.source_evidence_refs
                if _HASHED_REFERENCE.fullmatch(reference) is None
            )
            if unhashed_refs:
                findings.append(
                    AuditorChallenge(
                        challenge_type="unhashed_source_reference",
                        severity="medium",
                        stage=stage.stage,
                        detail=(
                            "source citations are locators, not content hashes; the CPA "
                            "must independently obtain and verify these artifacts"
                        ),
                        evidence_refs=unhashed_refs,
                    )
                )
        return AuditorChallengeReport(
            challenges=tuple(findings),
            human_review_required=bool(findings),
        )


def build_assertion_support_report(
    bundle: EvidenceBundle,
    assertions: tuple[ManagementAssertion, ...],
    *,
    signer: Signer,
    trusted_bundle_public_key: bytes,
    challenger: AuditBundleCompetitiveCouncil | None = None,
) -> AssertionSupportReport:
    """Map management assertions to verified stages and expose evidence gaps."""
    if not verify_evidence_bundle(
        bundle,
        trusted_bundle_public_key,
        require_complete=False,
    ):
        raise ValueError("assertion support requires a signature-verified evidence bundle")
    stage_by_name = {stage.stage: stage for stage in bundle.stages}
    maps: list[AssertionEvidenceMap] = []
    for assertion in assertions:
        verified_hashes: list[str] = []
        gaps: list[str] = []
        for stage_name in assertion.evidence_stages:
            stage = stage_by_name[stage_name]
            if stage.status == "verified" and stage.content_sha256 is not None:
                verified_hashes.append(f"sha256:{stage.content_sha256}")
            else:
                gaps.append(f"{stage_name}: {stage.detail}")
        maps.append(
            AssertionEvidenceMap(
                assertion_id=assertion.assertion_id,
                assertion_text=assertion.assertion_text,
                status="stage_data_verified" if not gaps else "stage_data_gaps",
                referenced_stages=assertion.evidence_stages,
                verified_stage_hashes=tuple(verified_hashes),
                gaps=tuple(gaps),
            )
        )
    audit_challenger = challenger or AuditBundleCompetitiveCouncil()
    auditor_challenge = audit_challenger.challenge(bundle)
    warnings = tuple(
        dict.fromkeys(
            warning
            for warning in (bundle.tier_warning, getattr(signer, "WARNING", None))
            if isinstance(warning, str)
        )
    )
    tier_warning = "; ".join(warnings) if warnings else None
    manifest = _assertion_manifest(
        bundle.engagement_id,
        bundle.bundle_sha256,
        tuple(maps),
        auditor_challenge,
        signer.key_id,
        tier_warning,
    )
    report_sha256 = hashlib.sha256(rfc8785.dumps(validate_json_value(manifest))).hexdigest()
    signature = base64.b64encode(signer.sign(bytes.fromhex(report_sha256))).decode("ascii")
    return AssertionSupportReport(
        engagement_id=bundle.engagement_id,
        bundle_sha256=bundle.bundle_sha256,
        evidence_maps=tuple(maps),
        auditor_challenge=auditor_challenge,
        report_sha256=report_sha256,
        signer_key_id=signer.key_id,
        signature_base64=signature,
        tier_warning=tier_warning,
    )


def verify_assertion_support_report(
    report: AssertionSupportReport,
    trusted_public_key: bytes,
) -> bool:
    """Verify the report digest and signature before CPA export."""
    manifest = _assertion_manifest(
        report.engagement_id,
        report.bundle_sha256,
        report.evidence_maps,
        report.auditor_challenge,
        report.signer_key_id,
        report.tier_warning,
    )
    expected_hash = hashlib.sha256(rfc8785.dumps(validate_json_value(manifest))).hexdigest()
    if expected_hash != report.report_sha256:
        return False
    try:
        signature = base64.b64decode(report.signature_base64, validate=True)
    except (ValueError, binascii.Error):
        return False
    return LocalDevSigner.verify(bytes.fromhex(expected_hash), signature, trusted_public_key)


def _assertion_manifest(
    engagement_id: str,
    bundle_sha256: str,
    evidence_maps: tuple[AssertionEvidenceMap, ...],
    auditor_challenge: AuditorChallengeReport,
    signer_key_id: str,
    tier_warning: str | None,
) -> dict[str, object]:
    return {
        "title": "Management Assertion Support Report",
        "disclaimer": (
            "This report organizes evidence references for management assertions; it does not "
            "establish that assertions are true. It is not an audit opinion, attestation, or "
            "claim of SOC 2 compliance."
        ),
        "engagement_id": engagement_id,
        "bundle_sha256": bundle_sha256,
        "evidence_maps": [item.model_dump(mode="json") for item in evidence_maps],
        "auditor_challenge": auditor_challenge.model_dump(mode="json"),
        "signer_key_id": signer_key_id,
        "tier_warning": tier_warning,
    }
