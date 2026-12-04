"""Signed SDLC evidence bundle and assertion support tests. @req REQ-008"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.api.reports import serialize_assertion_support_report
from app.evidence.assertion_support import (
    ManagementAssertion,
    build_assertion_support_report,
    verify_assertion_support_report,
)
from app.evidence.bundles import (
    EvidenceBundleBuilder,
    EvidenceBundleExportError,
    EvidenceBundleRequest,
    EvidenceStage,
    EvidenceStageSelection,
    export_evidence_bundle,
    verify_evidence_bundle,
)
from app.ledger.hashchain import JsonlLedger, LedgerVerificationError
from app.ledger.signing import LocalDevSigner
from app.memory.central_update_agent import CentralMemoryUpdateAgent
from app.memory.repository import SQLAlchemyBlackboardRepository, Tier0SQLiteStore
from app.memory.validated_write import CouncilProposal, ValidatedProposal

_STAGE_KEYS: dict[EvidenceStage, str] = {
    "requirements": "requirements",
    "design": "designs",
    "code": "code_reviews",
    "tests": "test_results",
    "scans": "scan_results",
    "approvals": "approvals",
    "release": "release_reports",
}


def _build_bundle(
    tmp_path: Path,
    *,
    unhashed_reference_stage: str | None = None,
) -> tuple[
    SQLAlchemyBlackboardRepository,
    LocalDevSigner,
    JsonlLedger,
    EvidenceBundleBuilder,
    EvidenceBundleRequest,
]:
    repository = Tier0SQLiteStore(str(tmp_path / "blackboard.sqlite3"))
    repository.create_schema()
    signer = LocalDevSigner(tmp_path / "signing-key.json")
    ledger = JsonlLedger(tmp_path / "ledger.jsonl", signer)
    writer = CentralMemoryUpdateAgent(repository, ledger=ledger)
    selections: list[EvidenceStageSelection] = []
    for index, (stage, state_key) in enumerate(_STAGE_KEYS.items(), start=1):
        source_ref = (
            "evidence://unhashed-source"
            if stage == unhashed_reference_stage
            else f"sha256:{index:064x}"
        )
        version = writer.commit(
            ValidatedProposal(
                council_id="audit",
                actor_id="principal:audit-agent",
                proposal=CouncilProposal(
                    what={state_key: [{"stage": stage, "record_id": f"{stage}-{index}"}]},
                    why=f"Record the {stage} evidence for the engagement.",
                    evidence=(source_ref,),
                ),
            )
        )
        selections.append(
            EvidenceStageSelection(stage=stage, version_number=version.version_number)
        )
    builder = EvidenceBundleBuilder(
        repository,
        ledger,
        signer,
        {signer.key_id: signer.public_key},
    )
    request = EvidenceBundleRequest(
        engagement_id="engagement-2026-q4",
        generated_at=datetime(2026, 12, 3, 8, tzinfo=UTC),
        stage_selections=tuple(selections),
    )
    return repository, signer, ledger, builder, request


def test_bundle_links_all_seven_stages_to_verified_central_versions_and_ledger(
    tmp_path: Path,
) -> None:
    repository, signer, _, builder, request = _build_bundle(tmp_path)
    try:
        bundle = builder.build(request)

        assert bundle.complete
        assert [stage.stage for stage in bundle.stages] == list(_STAGE_KEYS)
        assert all(stage.status == "verified" for stage in bundle.stages)
        assert verify_evidence_bundle(bundle, signer.public_key)
        assert bundle.tier_warning == "NOT FOR PRODUCTION"
        exported = export_evidence_bundle(bundle, signer.public_key)
        assert isinstance(exported["stages"], list)
        assert len(exported["stages"]) == 7
    finally:
        repository.engine.dispose()


def test_bundle_signature_covers_stage_data_and_incomplete_bundle_cannot_export(
    tmp_path: Path,
) -> None:
    repository, signer, _, builder, request = _build_bundle(tmp_path)
    try:
        bundle = builder.build(request)
        changed_stage = bundle.stages[0].model_copy(update={"data": {"tampered": True}})
        tampered = bundle.model_copy(update={"stages": (changed_stage, *bundle.stages[1:])})
        assert not verify_evidence_bundle(tampered, signer.public_key)
        assert not verify_evidence_bundle(bundle, b"x" * 32)
        with pytest.raises(ValueError, match="signature-verified"):
            build_assertion_support_report(
                tampered,
                (),
                signer=signer,
                trusted_bundle_public_key=signer.public_key,
            )

        incomplete_request = request.model_copy(
            update={"stage_selections": request.stage_selections[:-1]}
        )
        incomplete_bundle = builder.build(incomplete_request)
        assert not incomplete_bundle.complete
        assert verify_evidence_bundle(
            incomplete_bundle,
            signer.public_key,
            require_complete=False,
        )
        with pytest.raises(EvidenceBundleExportError, match="incomplete"):
            export_evidence_bundle(incomplete_bundle, signer.public_key)

        report = build_assertion_support_report(
            incomplete_bundle,
            (
                ManagementAssertion(
                    assertion_id="management-assertion-1",
                    assertion_text="Management maintains controlled release approvals.",
                    evidence_stages=("approvals", "release"),
                ),
            ),
            signer=signer,
            trusted_bundle_public_key=signer.public_key,
        )
        assert report.evidence_maps[0].status == "stage_data_gaps"
        assert report.auditor_challenge.human_review_required
        assert report.tier_warning == "NOT FOR PRODUCTION"
        assert any(
            challenge.stage == "release" and challenge.severity == "critical"
            for challenge in report.auditor_challenge.challenges
        )
        assert "not an audit opinion" in report.disclaimer
        assert "does not establish that assertions are true" in report.disclaimer
        assert "claim of SOC 2 compliance" in report.disclaimer
        assert verify_assertion_support_report(report, signer.public_key)
        serialized = serialize_assertion_support_report(report, signer.public_key)
        assert serialized["title"] == "Management Assertion Support Report"
        changed_report = report.model_copy(update={"bundle_sha256": "0" * 64})
        assert not verify_assertion_support_report(changed_report, signer.public_key)
    finally:
        repository.engine.dispose()


def test_competitive_auditor_flags_non_content_addressed_source_citations(
    tmp_path: Path,
) -> None:
    repository, signer, _, builder, request = _build_bundle(
        tmp_path,
        unhashed_reference_stage="tests",
    )
    try:
        bundle = builder.build(request)
        report = build_assertion_support_report(
            bundle,
            (
                ManagementAssertion(
                    assertion_id="management-assertion-2",
                    assertion_text="Management has traceable test evidence.",
                    evidence_stages=("tests",),
                ),
            ),
            signer=signer,
            trusted_bundle_public_key=signer.public_key,
        )

        assert bundle.complete
        assert report.evidence_maps[0].status == "stage_data_verified"
        assert any(
            challenge.challenge_type == "unhashed_source_reference" and challenge.stage == "tests"
            for challenge in report.auditor_challenge.challenges
        )
    finally:
        repository.engine.dispose()


def test_broken_ledger_chain_prevents_bundle_construction(tmp_path: Path) -> None:
    repository, _, ledger, builder, request = _build_bundle(tmp_path)
    ledger_path = tmp_path / "ledger.jsonl"
    try:
        original = ledger_path.read_bytes()
        altered = original.replace(b'"version_number":1', b'"version_number":9', 1)
        assert altered != original
        ledger_path.write_bytes(altered)

        with pytest.raises(LedgerVerificationError):
            builder.build(request)
    finally:
        repository.engine.dispose()
