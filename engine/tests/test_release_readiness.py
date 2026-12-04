"""Fixed, evidence-backed release readiness checklist tests. @req REQ-007"""

from __future__ import annotations

from datetime import UTC, date, datetime

import pytest
from app.api.reports import serialize_release_readiness_report
from app.release.readiness import (
    ApiCompatibilityReview,
    CircuitBreakerReview,
    DependencyReview,
    DriftReview,
    MigrationReview,
    PostReleaseLogReview,
    RateLimitReview,
    ReleaseApproval,
    ReleaseAssessment,
    ReleaseControlId,
    ReleaseEvidenceReference,
    RollbackReview,
    RunbookReview,
    SecretScan,
    StagedRollout,
    TimeoutReview,
    evaluate_release_readiness,
)
from pydantic import ValidationError

_COMMIT = "a" * 40
_AUTHOR = "oidc:issuer:release-author"
_APPROVER = "oidc:issuer:release-approver"
_RELEASED_AT = datetime(2026, 3, 1, 12, tzinfo=UTC)


class FakePrincipalVerifier:
    """Provide deterministic verified-principal results without network access."""

    def __init__(
        self,
        verified: frozenset[str] = frozenset({_AUTHOR, _APPROVER}),
        humans: frozenset[str] = frozenset({_AUTHOR, _APPROVER}),
        signed_approvals_valid: bool = True,
    ) -> None:
        self.verified = verified
        self.humans = humans
        self.signed_approvals_valid = signed_approvals_valid

    def is_verified_principal(self, principal_id: str) -> bool:
        return principal_id in self.verified

    def is_verified_human(self, principal_id: str) -> bool:
        return principal_id in self.humans

    def is_valid_signed_approval(self, approval: ReleaseApproval) -> bool:
        return self.signed_approvals_valid and approval.evidence_ref.system == "test-system"


def _evidence(locator: str) -> ReleaseEvidenceReference:
    return ReleaseEvidenceReference(
        system="test-system",
        locator=locator,
        sha256="1" * 64,
    )


def _assessment(**overrides: object) -> ReleaseAssessment:
    values: dict[str, object] = {
        "release_id": "release-2026.03",
        "commit_sha": _COMMIT,
        "assessed_on": date(2026, 3, 3),
        "author_principal_id": _AUTHOR,
        "released_at": _RELEASED_AT,
        "staged_rollout": StagedRollout(
            plan_complete=True,
            traffic_percentages=(5, 25, 100),
            rollback_trigger="Error rate exceeds the approved threshold.",
            evidence_refs=(_evidence("rollout/plan"),),
        ),
        "migration_review": MigrationReview(
            review_complete=True,
            schema_changed=True,
            backward_compatible=True,
            expand_contract=True,
            destructive_operations_deferred=True,
            previous_version_tested=True,
            evidence_refs=(_evidence("migration/review"),),
        ),
        "api_compatibility": ApiCompatibilityReview(
            review_complete=True,
            breaking_change_count=0,
            evidence_refs=(_evidence("api/compatibility"),),
        ),
        "dependency_review": DependencyReview(
            scan_complete=True,
            critical_vulnerability_count=0,
            high_vulnerability_count=0,
            prohibited_license_count=0,
            unpinned_dependency_count=0,
            evidence_refs=(_evidence("dependencies/report"),),
        ),
        "secret_scan": SecretScan(
            scan_complete=True,
            exposed_key_count=0,
            evidence_refs=(_evidence("secrets/report"),),
        ),
        "runbook_review": RunbookReview(
            review_complete=True,
            covered_sections=frozenset(
                {
                    "service_overview",
                    "dashboards_and_alerts",
                    "escalation",
                    "communications",
                    "recovery",
                    "owner",
                }
            ),
            evidence_refs=(_evidence("runbook/review"),),
        ),
        "rollback_review": RollbackReview(
            plan_complete=True,
            rollback_trigger="Error rate exceeds the approved threshold.",
            steps=("Revert to the prior deployment.",),
            tested=True,
            evidence_refs=(_evidence("rollback/rehearsal"),),
        ),
        "post_release_log_review": PostReleaseLogReview(
            analysis_complete=True,
            window_start=datetime(2026, 3, 1, 12, 1, tzinfo=UTC),
            window_end=datetime(2026, 3, 2, 12, tzinfo=UTC),
            incident_count=1,
            unexplained_incident_count=0,
            root_cause_evidence_refs=(_evidence("logs/root-cause"),),
            evidence_refs=(_evidence("logs/analysis"),),
        ),
        "timeout_review": TimeoutReview(
            implemented=True,
            tested=True,
            test_passed=True,
            timeout_milliseconds=5000,
            evidence_refs=(_evidence("resilience/timeouts"),),
        ),
        "circuit_breaker_review": CircuitBreakerReview(
            implemented=True,
            tested=True,
            test_passed=True,
            failure_threshold=5,
            open_duration_seconds=30,
            evidence_refs=(_evidence("resilience/circuit-breaker"),),
        ),
        "rate_limit_review": RateLimitReview(
            implemented=True,
            tested=True,
            test_passed=True,
            requests_per_window=100,
            window_seconds=60,
            evidence_refs=(_evidence("resilience/rate-limit"),),
        ),
        "exposure_drift_review": DriftReview(
            comparison_complete=True,
            unapproved_change_count=0,
            baseline_evidence_refs=(_evidence("exposure/baseline"),),
            current_evidence_refs=(_evidence("exposure/current"),),
        ),
        "permission_drift_review": DriftReview(
            comparison_complete=True,
            unapproved_change_count=0,
            baseline_evidence_refs=(_evidence("permissions/baseline"),),
            current_evidence_refs=(_evidence("permissions/current"),),
        ),
    }
    values.update(overrides)
    return ReleaseAssessment.model_validate(values)


def _approval(
    *,
    approver: str = _APPROVER,
    expires_on: date = date(2026, 3, 4),
    control_id: ReleaseControlId = "CTRL-CUSTOM-021",
    approved_at: datetime = datetime(2026, 3, 1, 11, tzinfo=UTC),
) -> ReleaseApproval:
    return ReleaseApproval(
        control_id=control_id,
        kind="accepted_risk",
        approver_principal_id=approver,
        reason="Temporary, documented exception while remediation is scheduled.",
        approved_at=approved_at,
        expires_on=expires_on,
        evidence_ref=_evidence("approvals/release-waiver"),
    )


def test_complete_checklist_produces_comparable_advisory_go_report() -> None:
    report = evaluate_release_readiness(_assessment(), FakePrincipalVerifier())
    serialized = serialize_release_readiness_report(report)

    assert report.verdict == "Go"
    assert report.authority == "ADVISORY - NOT THE GATE"
    assert len(report.checks) == 13
    assert {check.status for check in report.checks} == {"pass"}
    assert all(check.evidence_refs for check in report.checks)
    assert serialized["verdict"] == "Go"
    assert serialized["authority"] == "ADVISORY - NOT THE GATE"
    serialized_checks = serialized["checks"]
    assert isinstance(serialized_checks, list)
    assert len(serialized_checks) == 13
    assert (
        report.assessment_sha256
        == evaluate_release_readiness(_assessment(), FakePrincipalVerifier()).assessment_sha256
    )


def test_missing_post_release_logs_is_unavailable_and_blocks_go() -> None:
    report = evaluate_release_readiness(
        _assessment(post_release_log_review=None),
        FakePrincipalVerifier(),
    )

    log_check = next(check for check in report.checks if check.control_id == "CTRL-CUSTOM-025")
    assert report.verdict == "No-Go"
    assert log_check.status == "unavailable"
    assert log_check.evidence_refs[0].system == "release_assessment_input"


def test_active_independent_approval_resolves_failed_check_and_is_reported() -> None:
    assessment = _assessment(
        dependency_review=DependencyReview(
            scan_complete=True,
            critical_vulnerability_count=0,
            high_vulnerability_count=1,
            prohibited_license_count=0,
            unpinned_dependency_count=0,
            evidence_refs=(_evidence("dependencies/report"),),
        ),
        approvals=(_approval(),),
    )

    report = evaluate_release_readiness(assessment, FakePrincipalVerifier())
    dependency_check = next(
        check for check in report.checks if check.control_id == "CTRL-CUSTOM-021"
    )

    assert report.verdict == "Go"
    assert dependency_check.status == "fail"
    assert dependency_check.disposition == "accepted_risk"
    assert report.approvals[0].effective
    assert report.approvals[0].reason
    assert report.approvals[0].approver_principal_id == _APPROVER
    assert report.approvals[0].expires_on == date(2026, 3, 4)
    assert any(ref.locator == "approvals/release-waiver" for ref in dependency_check.evidence_refs)


def test_unverifiable_signed_approval_does_not_resolve_failed_check() -> None:
    failed_dependencies = DependencyReview(
        scan_complete=True,
        critical_vulnerability_count=0,
        high_vulnerability_count=1,
        prohibited_license_count=0,
        unpinned_dependency_count=0,
        evidence_refs=(_evidence("dependencies/report"),),
    )
    assessment = _assessment(
        dependency_review=failed_dependencies,
        approvals=(_approval(),),
    )

    report = evaluate_release_readiness(
        assessment,
        FakePrincipalVerifier(signed_approvals_valid=False),
    )

    assert report.verdict == "No-Go"
    assert not report.approvals[0].effective
    assert "approval signature or evidence could not be verified" in report.approvals[0].issues


def test_approval_issued_after_release_does_not_resolve_failed_check() -> None:
    failed_dependencies = DependencyReview(
        scan_complete=True,
        critical_vulnerability_count=0,
        high_vulnerability_count=1,
        prohibited_license_count=0,
        unpinned_dependency_count=0,
        evidence_refs=(_evidence("dependencies/report"),),
    )
    assessment = _assessment(
        dependency_review=failed_dependencies,
        approvals=(_approval(approved_at=datetime(2026, 3, 2, 10, tzinfo=UTC)),),
    )

    report = evaluate_release_readiness(assessment, FakePrincipalVerifier())

    assert report.verdict == "No-Go"
    assert not report.approvals[0].effective
    assert "approval was issued after the release" in report.approvals[0].issues


@pytest.mark.parametrize(
    ("approver", "expiry", "verified", "humans", "expected_issue"),
    [
        (
            _AUTHOR,
            date(2026, 3, 4),
            frozenset({_AUTHOR}),
            frozenset({_AUTHOR}),
            "approver is the release author",
        ),
        (
            _APPROVER,
            date(2026, 3, 2),
            frozenset({_AUTHOR, _APPROVER}),
            frozenset({_APPROVER}),
            "approval has expired",
        ),
        (
            _APPROVER,
            date(2026, 3, 4),
            frozenset({_AUTHOR}),
            frozenset(),
            "approver is not a verified human principal",
        ),
    ],
)
def test_invalid_approval_is_listed_but_does_not_change_no_go(
    approver: str,
    expiry: date,
    verified: frozenset[str],
    humans: frozenset[str],
    expected_issue: str,
) -> None:
    failed_dependencies = DependencyReview(
        scan_complete=True,
        critical_vulnerability_count=0,
        high_vulnerability_count=1,
        prohibited_license_count=0,
        unpinned_dependency_count=0,
        evidence_refs=(_evidence("dependencies/report"),),
    )
    assessment = _assessment(
        dependency_review=failed_dependencies,
        approvals=(_approval(approver=approver, expires_on=expiry),),
    )

    report = evaluate_release_readiness(
        assessment,
        FakePrincipalVerifier(verified=verified, humans=humans),
    )

    assert report.verdict == "No-Go"
    assert not report.approvals[0].effective
    assert expected_issue in report.approvals[0].issues


def test_unverified_release_author_blocks_go() -> None:
    report = evaluate_release_readiness(
        _assessment(),
        FakePrincipalVerifier(verified=frozenset(), humans=frozenset()),
    )

    assert report.verdict == "No-Go"
    assert report.identity_issues == ("release author principal is not verified",)


def test_post_release_analysis_requires_root_cause_evidence_for_incidents() -> None:
    logs = PostReleaseLogReview(
        analysis_complete=True,
        window_start=datetime(2026, 3, 1, 12, 1, tzinfo=UTC),
        window_end=datetime(2026, 3, 2, 12, tzinfo=UTC),
        incident_count=1,
        unexplained_incident_count=1,
        evidence_refs=(_evidence("logs/analysis"),),
    )

    report = evaluate_release_readiness(
        _assessment(post_release_log_review=logs),
        FakePrincipalVerifier(),
    )
    log_check = next(check for check in report.checks if check.control_id == "CTRL-CUSTOM-025")

    assert report.verdict == "No-Go"
    assert log_check.status == "fail"
    assert "root-cause evidence" in log_check.detail


@pytest.mark.parametrize(
    ("field_name", "evidence", "control_id"),
    [
        (
            "api_compatibility",
            ApiCompatibilityReview(
                review_complete=True,
                breaking_change_count=1,
                evidence_refs=(_evidence("api/compatibility"),),
            ),
            "CTRL-CUSTOM-020",
        ),
        (
            "secret_scan",
            SecretScan(
                scan_complete=True,
                exposed_key_count=1,
                evidence_refs=(_evidence("secrets/report"),),
            ),
            "CTRL-CUSTOM-022",
        ),
        (
            "runbook_review",
            RunbookReview(
                review_complete=True,
                covered_sections=frozenset({"service_overview"}),
                evidence_refs=(_evidence("runbook/review"),),
            ),
            "CTRL-CUSTOM-023",
        ),
        (
            "rollback_review",
            RollbackReview(
                plan_complete=True,
                rollback_trigger="Error-rate threshold exceeded.",
                steps=("Revert to prior version.",),
                tested=False,
                evidence_refs=(_evidence("rollback/rehearsal"),),
            ),
            "CTRL-CUSTOM-024",
        ),
        (
            "timeout_review",
            TimeoutReview(
                implemented=True,
                tested=True,
                test_passed=False,
                timeout_milliseconds=5000,
                evidence_refs=(_evidence("resilience/timeouts"),),
            ),
            "CTRL-CUSTOM-026",
        ),
        (
            "circuit_breaker_review",
            CircuitBreakerReview(
                implemented=True,
                tested=True,
                test_passed=False,
                failure_threshold=5,
                open_duration_seconds=30,
                evidence_refs=(_evidence("resilience/circuit-breaker"),),
            ),
            "CTRL-CUSTOM-027",
        ),
        (
            "rate_limit_review",
            RateLimitReview(
                implemented=True,
                tested=True,
                test_passed=False,
                requests_per_window=100,
                window_seconds=60,
                evidence_refs=(_evidence("resilience/rate-limit"),),
            ),
            "CTRL-CUSTOM-028",
        ),
        (
            "exposure_drift_review",
            DriftReview(
                comparison_complete=True,
                unapproved_change_count=1,
                baseline_evidence_refs=(_evidence("exposure/baseline"),),
                current_evidence_refs=(_evidence("exposure/current"),),
            ),
            "CTRL-CUSTOM-029",
        ),
        (
            "permission_drift_review",
            DriftReview(
                comparison_complete=True,
                unapproved_change_count=1,
                baseline_evidence_refs=(_evidence("permissions/baseline"),),
                current_evidence_refs=(_evidence("permissions/current"),),
            ),
            "CTRL-CUSTOM-030",
        ),
    ],
)
def test_known_release_risks_fail_their_specific_checks(
    field_name: str,
    evidence: object,
    control_id: ReleaseControlId,
) -> None:
    report = evaluate_release_readiness(
        _assessment(**{field_name: evidence}),
        FakePrincipalVerifier(),
    )

    assert report.verdict == "No-Go"
    assert next(check for check in report.checks if check.control_id == control_id).status == "fail"


def test_rollout_must_be_increasing_and_finish_at_full_rollout() -> None:
    with pytest.raises(ValidationError, match="strictly increasing"):
        StagedRollout(
            plan_complete=True,
            traffic_percentages=(10, 10, 100),
            rollback_trigger="Error-rate threshold exceeded.",
            evidence_refs=(_evidence("rollout/plan"),),
        )

    with pytest.raises(ValidationError, match="final rollout stage"):
        StagedRollout(
            plan_complete=True,
            traffic_percentages=(10, 50),
            rollback_trigger="Error-rate threshold exceeded.",
            evidence_refs=(_evidence("rollout/plan"),),
        )
