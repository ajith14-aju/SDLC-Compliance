"""Evidence-backed fixed release checklist and Go/No-Go report. @req REQ-007"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, date, datetime
from typing import Literal, Protocol, Self

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.policy.models import ExceptionProjection

ReleaseControlId = Literal[
    "CTRL-CUSTOM-018",
    "CTRL-CUSTOM-019",
    "CTRL-CUSTOM-020",
    "CTRL-CUSTOM-021",
    "CTRL-CUSTOM-022",
    "CTRL-CUSTOM-023",
    "CTRL-CUSTOM-024",
    "CTRL-CUSTOM-025",
    "CTRL-CUSTOM-026",
    "CTRL-CUSTOM-027",
    "CTRL-CUSTOM-028",
    "CTRL-CUSTOM-029",
    "CTRL-CUSTOM-030",
]
CheckStatus = Literal["pass", "fail", "unavailable"]
ExceptionKind = Literal["waived_check", "accepted_risk", "override"]
RunbookSection = Literal[
    "service_overview",
    "dashboards_and_alerts",
    "escalation",
    "communications",
    "recovery",
    "owner",
]


class ReleaseEvidenceReference(BaseModel):
    """Content-addressed pointer to evidence from a system of record."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    system: str = Field(min_length=1, max_length=100)
    locator: str = Field(min_length=1, max_length=2000)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class StagedRollout(BaseModel):
    """Explicit progressive rollout stages and rollback trigger."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    plan_complete: bool
    traffic_percentages: tuple[int, ...] = Field(min_length=2)
    rollback_trigger: str = Field(min_length=1, max_length=2000)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def requires_increasing_stages_ending_at_full_rollout(self) -> Self:
        if any(not 1 <= value <= 100 for value in self.traffic_percentages):
            raise ValueError("rollout traffic percentages must be between 1 and 100")
        if tuple(sorted(set(self.traffic_percentages))) != self.traffic_percentages:
            raise ValueError("rollout traffic percentages must be strictly increasing")
        if self.traffic_percentages[-1] != 100:
            raise ValueError("the final rollout stage must reach 100 percent")
        return self


class MigrationReview(BaseModel):
    """Schema-change review, including compatibility with the prior application."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    review_complete: bool
    schema_changed: bool
    backward_compatible: bool | None = None
    expand_contract: bool | None = None
    destructive_operations_deferred: bool | None = None
    previous_version_tested: bool | None = None
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class ApiCompatibilityReview(BaseModel):
    """Machine- or human-reviewed API compatibility result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    review_complete: bool
    breaking_change_count: int = Field(ge=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class DependencyReview(BaseModel):
    """Dependency, vulnerability, license, and pinning evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_complete: bool
    critical_vulnerability_count: int = Field(ge=0)
    high_vulnerability_count: int = Field(ge=0)
    prohibited_license_count: int = Field(ge=0)
    unpinned_dependency_count: int = Field(ge=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class SecretScan(BaseModel):
    """Complete secret scan with an explicit exposed-key count."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_complete: bool
    exposed_key_count: int = Field(ge=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class RunbookReview(BaseModel):
    """Runbook coverage for operating and recovering the release."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    review_complete: bool
    covered_sections: frozenset[RunbookSection]
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class RollbackReview(BaseModel):
    """Rollback steps, trigger, and rehearsal evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    plan_complete: bool
    rollback_trigger: str = Field(min_length=1, max_length=2000)
    steps: tuple[str, ...]
    tested: bool
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class PostReleaseLogReview(BaseModel):
    """Post-release monitoring evidence and incident root-cause status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis_complete: bool
    window_start: datetime
    window_end: datetime
    incident_count: int = Field(ge=0)
    unexplained_incident_count: int = Field(ge=0)
    root_cause_evidence_refs: tuple[ReleaseEvidenceReference, ...] = ()
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)

    @field_validator("window_start", "window_end")
    @classmethod
    def requires_timezone_aware_window(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("log analysis timestamps must include a timezone")
        return value

    @model_validator(mode="after")
    def validates_window_and_incident_counts(self) -> Self:
        if self.window_end <= self.window_start:
            raise ValueError("log analysis window end must be after its start")
        if self.unexplained_incident_count > self.incident_count:
            raise ValueError("unexplained incidents cannot exceed the incident count")
        return self


class TimeoutReview(BaseModel):
    """Configured and exercised timeout behavior."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    implemented: bool
    tested: bool
    test_passed: bool
    timeout_milliseconds: int = Field(gt=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class CircuitBreakerReview(BaseModel):
    """Configured and exercised circuit-breaker behavior."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    implemented: bool
    tested: bool
    test_passed: bool
    failure_threshold: int = Field(gt=0)
    open_duration_seconds: int = Field(gt=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class RateLimitReview(BaseModel):
    """Configured and exercised rate-limit behavior."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    implemented: bool
    tested: bool
    test_passed: bool
    requests_per_window: int = Field(gt=0)
    window_seconds: int = Field(gt=0)
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class DriftReview(BaseModel):
    """Baseline-to-current comparison for exposure or permission drift."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    comparison_complete: bool
    unapproved_change_count: int = Field(ge=0)
    baseline_evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)
    current_evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)


class ReleaseApproval(BaseModel):
    """Signed, expiring waiver or accepted-risk approval."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    control_id: ReleaseControlId
    kind: ExceptionKind
    approver_principal_id: str = Field(min_length=1, max_length=500)
    reason: str = Field(min_length=1, max_length=4000)
    approved_at: datetime
    expires_on: date
    evidence_ref: ReleaseEvidenceReference

    @field_validator("approver_principal_id")
    @classmethod
    def requires_principal_id_not_email(cls, value: str) -> str:
        if "@" in value:
            raise ValueError("approver must be keyed by verified principal ID, not email")
        return value

    @field_validator("approved_at")
    @classmethod
    def requires_aware_approval_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("approval timestamp must include a timezone")
        return value


class ReleaseAssessment(BaseModel):
    """Validated inputs for one deterministic release-readiness run."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    release_id: str = Field(min_length=1, max_length=200)
    commit_sha: str = Field(pattern=r"^(?i:[a-f0-9]{40}|[a-f0-9]{64})$")
    assessed_on: date
    author_principal_id: str = Field(min_length=1, max_length=500)
    released_at: datetime | None = None
    staged_rollout: StagedRollout | None = None
    migration_review: MigrationReview | None = None
    api_compatibility: ApiCompatibilityReview | None = None
    dependency_review: DependencyReview | None = None
    secret_scan: SecretScan | None = None
    runbook_review: RunbookReview | None = None
    rollback_review: RollbackReview | None = None
    post_release_log_review: PostReleaseLogReview | None = None
    timeout_review: TimeoutReview | None = None
    circuit_breaker_review: CircuitBreakerReview | None = None
    rate_limit_review: RateLimitReview | None = None
    exposure_drift_review: DriftReview | None = None
    permission_drift_review: DriftReview | None = None
    approvals: tuple[ReleaseApproval, ...] = ()

    @field_validator("author_principal_id")
    @classmethod
    def author_is_not_an_email(cls, value: str) -> str:
        if "@" in value:
            raise ValueError("author must be keyed by principal ID, not email")
        return value

    @field_validator("released_at")
    @classmethod
    def release_timestamp_is_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("release timestamp must include a timezone")
        return value

    @model_validator(mode="after")
    def approvals_are_unique_per_control(self) -> Self:
        control_ids = [approval.control_id for approval in self.approvals]
        if len(control_ids) != len(set(control_ids)):
            raise ValueError("only one waiver or accepted risk may target each control")
        return self


class PrincipalVerifier(Protocol):
    """Trusted identity adapter used to verify principals and human approvers."""

    def is_verified_principal(self, principal_id: str) -> bool:
        """Return whether the principal ID has been verified by the identity provider."""

    def is_verified_human(self, principal_id: str) -> bool:
        """Return whether the principal ID resolves to a verified human."""

    def is_valid_signed_approval(self, approval: ReleaseApproval) -> bool:
        """Verify the approval signature and its linked evidence with a trusted key."""

    def is_valid_signed_exception(self, exception: ExceptionProjection) -> bool:
        """Verify the engine signature and ledger reference of an override."""


class ReleaseCheckResult(BaseModel):
    """One fixed checklist result with source evidence and an optional disposition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: ReleaseControlId
    check: str
    status: CheckStatus
    detail: str
    evidence_refs: tuple[ReleaseEvidenceReference, ...] = Field(min_length=1)
    disposition: ExceptionKind | None = None


class ApprovalDisposition(BaseModel):
    """Report entry for every submitted waiver, including ineffective approvals."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: ReleaseControlId
    kind: ExceptionKind
    approver_principal_id: str
    reason: str
    expires_on: date
    evidence_ref: ReleaseEvidenceReference
    effective: bool
    issues: tuple[str, ...] = ()


class ReleaseReadinessReport(BaseModel):
    """Comparable Go/No-Go result; advisory reports are never the release gate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    release_id: str
    commit_sha: str
    assessed_on: date
    authority: Literal["ADVISORY - NOT THE GATE"] = "ADVISORY - NOT THE GATE"
    verdict: Literal["Go", "No-Go"]
    assessment_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    author_principal_id: str
    identity_issues: tuple[str, ...] = ()
    checks: tuple[ReleaseCheckResult, ...] = Field(min_length=13, max_length=13)
    approvals: tuple[ApprovalDisposition, ...] = ()
    exceptions: tuple[ExceptionProjection, ...] = ()


_CHECKS: tuple[tuple[ReleaseControlId, str, str], ...] = (
    ("CTRL-CUSTOM-018", "Staged rollout plan", "staged_rollout"),
    ("CTRL-CUSTOM-019", "Backward-compatible migrations", "migration_review"),
    ("CTRL-CUSTOM-020", "API compatibility", "api_compatibility"),
    ("CTRL-CUSTOM-021", "Dependency evaluation", "dependency_review"),
    ("CTRL-CUSTOM-022", "Exposed-key scan", "secret_scan"),
    ("CTRL-CUSTOM-023", "Runbook completeness", "runbook_review"),
    ("CTRL-CUSTOM-024", "Rollback completeness", "rollback_review"),
    ("CTRL-CUSTOM-025", "Post-release log analysis", "post_release_log_review"),
    ("CTRL-CUSTOM-026", "Timeout resilience", "timeout_review"),
    ("CTRL-CUSTOM-027", "Circuit-breaker resilience", "circuit_breaker_review"),
    ("CTRL-CUSTOM-028", "Rate-limit resilience", "rate_limit_review"),
    ("CTRL-CUSTOM-029", "Exposure drift", "exposure_drift_review"),
    ("CTRL-CUSTOM-030", "Permission drift", "permission_drift_review"),
)


def evaluate_release_readiness(
    assessment: ReleaseAssessment,
    principal_verifier: PrincipalVerifier,
    exceptions: Sequence[ExceptionProjection] = (),
    *,
    now: datetime | None = None,
) -> ReleaseReadinessReport:
    """Evaluate the fixed release checklist and derive an advisory verdict."""
    evaluated_at = now or datetime.now(UTC)
    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() is None:
        raise ValueError("release evaluation time must include a timezone")
    manifest = assessment.model_dump(mode="json")
    if assessment.runbook_review is not None:
        manifest["runbook_review"]["covered_sections"] = sorted(
            assessment.runbook_review.covered_sections
        )
    manifest_hash = hashlib.sha256(rfc8785.dumps(manifest)).hexdigest()
    checks = [
        _evaluate_check(assessment, control_id, check_name, field_name, manifest_hash)
        for control_id, check_name, field_name in _CHECKS
    ]

    identity_issues: list[str] = []
    if not principal_verifier.is_verified_principal(assessment.author_principal_id):
        identity_issues.append("release author principal is not verified")

    approval_dispositions: list[ApprovalDisposition] = []
    approval_by_control = {approval.control_id: approval for approval in assessment.approvals}
    for approval in assessment.approvals:
        issues: list[str] = []
        if approval.approver_principal_id == assessment.author_principal_id:
            issues.append("approver is the release author")
        if not principal_verifier.is_verified_human(approval.approver_principal_id):
            issues.append("approver is not a verified human principal")
        if not principal_verifier.is_valid_signed_approval(approval):
            issues.append("approval signature or evidence could not be verified")
        if approval.approved_at.date() > assessment.assessed_on:
            issues.append("approval was issued after the assessment date")
        if assessment.released_at is not None and approval.approved_at > assessment.released_at:
            issues.append("approval was issued after the release")
        if approval.expires_on < assessment.assessed_on:
            issues.append("approval has expired")
        matching_check = next(
            result for result in checks if result.control_id == approval.control_id
        )
        if matching_check.status == "pass":
            issues.append("approval targets a check that already passes")
        effective = not issues
        approval_dispositions.append(
            ApprovalDisposition(
                control_id=approval.control_id,
                kind=approval.kind,
                approver_principal_id=approval.approver_principal_id,
                reason=approval.reason,
                expires_on=approval.expires_on,
                evidence_ref=approval.evidence_ref,
                effective=effective,
                issues=tuple(issues),
            )
        )
        if effective:
            index = checks.index(matching_check)
            checks[index] = matching_check.model_copy(
                update={
                    "disposition": approval.kind,
                    "evidence_refs": (
                        *matching_check.evidence_refs,
                        approval.evidence_ref,
                    ),
                }
            )

    exception_dispositions: list[ExceptionProjection] = []
    effective_exception_controls: set[str] = set()
    for exception in exceptions:
        exception_issues: list[str] = []
        status = exception.status
        effective = False
        if exception.expires_at <= evaluated_at:
            status = "expired"
            exception_issues.append("exception has expired")
        elif status == "approved":
            if not principal_verifier.is_valid_signed_exception(exception):
                exception_issues.append(
                    "exception signature or ledger evidence could not be verified"
                )
            if not principal_verifier.is_verified_human(exception.approver_id or ""):
                exception_issues.append("approver is not a verified human principal")
            if exception.approver_id == assessment.author_principal_id:
                exception_issues.append("approver is the release author")
            if exception.control_id is not None:
                exception_check = next(
                    (item for item in checks if item.control_id == exception.control_id),
                    None,
                )
                if exception_check is None:
                    exception_issues.append(
                        "exception targets a control outside the release checklist"
                    )
                elif exception_check.status == "pass":
                    exception_issues.append("exception targets a check that already passes")
            else:
                exception_check = None
            effective = not exception_issues and status == "approved"
            if effective and exception_check is not None:
                index = checks.index(exception_check)
                checks[index] = exception_check.model_copy(
                    update={
                        "disposition": "override",
                        "evidence_refs": (
                            *exception_check.evidence_refs,
                            ReleaseEvidenceReference(
                                system="signed_exception_ledger",
                                locator=exception.request_id,
                                sha256=exception.evidence_ref.removeprefix("sha256:"),
                            ),
                        ),
                    }
                )
                effective_exception_controls.add(exception_check.control_id)
        else:
            exception_issues.append("exception is not approved")
        exception_dispositions.append(
            exception.model_copy(
                update={
                    "status": status,
                    "effective": effective,
                    "issues": tuple(exception_issues),
                }
            )
        )

    all_checks_resolved = all(
        result.status == "pass"
        or (
            result.control_id in approval_by_control
            and any(
                disposition.control_id == result.control_id and disposition.effective
                for disposition in approval_dispositions
            )
        )
        or result.control_id in effective_exception_controls
        for result in checks
    )
    all_approvals_valid = all(item.effective for item in approval_dispositions)
    verdict: Literal["Go", "No-Go"] = (
        "Go" if all_checks_resolved and all_approvals_valid and not identity_issues else "No-Go"
    )
    return ReleaseReadinessReport(
        release_id=assessment.release_id,
        commit_sha=assessment.commit_sha,
        assessed_on=assessment.assessed_on,
        verdict=verdict,
        assessment_sha256=manifest_hash,
        author_principal_id=assessment.author_principal_id,
        identity_issues=tuple(identity_issues),
        checks=tuple(checks),
        approvals=tuple(approval_dispositions),
        exceptions=tuple(exception_dispositions),
    )


def _evaluate_check(
    assessment: ReleaseAssessment,
    control_id: ReleaseControlId,
    check_name: str,
    field_name: str,
    manifest_hash: str,
) -> ReleaseCheckResult:
    """Evaluate one fixed control, preserving unavailable evidence as unavailable."""
    source = getattr(assessment, field_name)
    evidence = list(getattr(source, "evidence_refs", ())) if source is not None else []
    if source is None:
        evidence.append(_manifest_reference(manifest_hash, field_name))
        return _result(
            control_id,
            check_name,
            "unavailable",
            "required evidence was not supplied",
            evidence,
        )

    status: CheckStatus
    detail: str
    if field_name == "staged_rollout":
        status = "pass" if source.plan_complete else "fail"
        detail = (
            "progressive stages reach 100 percent"
            if source.plan_complete
            else "rollout plan is incomplete"
        )
    elif field_name == "migration_review":
        if not source.review_complete:
            status, detail = "unavailable", "migration review is incomplete"
        elif not source.schema_changed:
            status, detail = "pass", "schema review found no migration in this release"
        else:
            migration_ok = all(
                value is True
                for value in (
                    source.backward_compatible,
                    source.expand_contract,
                    source.destructive_operations_deferred,
                    source.previous_version_tested,
                )
            )
            status = "pass" if migration_ok else "fail"
            detail = (
                "migration is backward-compatible and tested with the prior version"
                if migration_ok
                else (
                    "migration lacks backward compatibility, expand-contract safety, "
                    "deferred destructive operations, or prior-version testing"
                )
            )
    elif field_name == "api_compatibility":
        if not source.review_complete:
            status, detail = "unavailable", "API compatibility review is incomplete"
        else:
            status = "pass" if source.breaking_change_count == 0 else "fail"
            detail = (
                "no breaking API changes were reported"
                if status == "pass"
                else f"{source.breaking_change_count} breaking API change(s) were reported"
            )
    elif field_name == "dependency_review":
        if not source.scan_complete:
            status, detail = "unavailable", "dependency evaluation is incomplete"
        else:
            violations = (
                source.critical_vulnerability_count
                + source.high_vulnerability_count
                + source.prohibited_license_count
                + source.unpinned_dependency_count
            )
            status = "pass" if violations == 0 else "fail"
            detail = (
                "dependencies have no critical/high vulnerabilities, prohibited "
                "licenses, or unpinned versions"
                if status == "pass"
                else (
                    "dependency criteria failed: "
                    f"{source.critical_vulnerability_count} critical, "
                    f"{source.high_vulnerability_count} high, "
                    f"{source.prohibited_license_count} prohibited-license, "
                    f"{source.unpinned_dependency_count} unpinned"
                )
            )
    elif field_name == "secret_scan":
        if not source.scan_complete:
            status, detail = "unavailable", "secret scan is incomplete"
        else:
            status = "pass" if source.exposed_key_count == 0 else "fail"
            detail = (
                "no exposed keys were reported"
                if status == "pass"
                else f"{source.exposed_key_count} exposed key(s) were reported"
            )
    elif field_name == "runbook_review":
        if not source.review_complete:
            status, detail = "unavailable", "runbook review is incomplete"
        else:
            required = {
                "service_overview",
                "dashboards_and_alerts",
                "escalation",
                "communications",
                "recovery",
                "owner",
            }
            missing = sorted(required - source.covered_sections)
            status = "pass" if not missing else "fail"
            detail = (
                "all required runbook sections are present"
                if not missing
                else f"missing runbook sections: {', '.join(missing)}"
            )
    elif field_name == "rollback_review":
        if not source.plan_complete:
            status, detail = "unavailable", "rollback plan review is incomplete"
        else:
            rollback_ok = bool(source.steps) and source.tested
            status = "pass" if rollback_ok else "fail"
            detail = (
                "rollback has documented steps and a successful rehearsal"
                if rollback_ok
                else "rollback steps are missing or the rollback has not been tested"
            )
    elif field_name == "post_release_log_review":
        if not source.analysis_complete:
            status, detail = "unavailable", "post-release log analysis is incomplete"
        elif assessment.released_at is None:
            status, detail = "unavailable", "release timestamp is missing"
        elif source.window_start < assessment.released_at:
            status, detail = "fail", "log analysis window begins before this release"
        elif source.window_end.date() > assessment.assessed_on:
            status, detail = "fail", "log analysis window extends beyond the assessment date"
        elif source.unexplained_incident_count > 0:
            status, detail = (
                "fail",
                f"{source.unexplained_incident_count} incident(s) lack root-cause evidence",
            )
        elif source.incident_count > 0 and not source.root_cause_evidence_refs:
            status, detail = "fail", "incidents were reported without root-cause evidence"
        else:
            status, detail = (
                "pass",
                "post-release logs were analyzed and all incidents have root-cause evidence",
            )
        evidence.extend(source.root_cause_evidence_refs)
    elif field_name in ("timeout_review", "circuit_breaker_review", "rate_limit_review"):
        if not source.implemented:
            status, detail = "fail", f"{check_name} are not implemented"
        elif not source.tested:
            status, detail = "unavailable", f"{check_name} have not been tested"
        else:
            status = "pass" if source.test_passed else "fail"
            detail = (
                f"{check_name} passed their resilience test"
                if status == "pass"
                else f"{check_name} failed their resilience test"
            )
    elif field_name in ("exposure_drift_review", "permission_drift_review"):
        if not source.comparison_complete:
            status, detail = "unavailable", f"{check_name} comparison is incomplete"
        else:
            status = "pass" if source.unapproved_change_count == 0 else "fail"
            detail = (
                f"no unapproved {check_name.lower()} changes were reported"
                if status == "pass"
                else (
                    f"{source.unapproved_change_count} unapproved "
                    f"{check_name.lower()} change(s) were reported"
                )
            )
        evidence.extend(source.baseline_evidence_refs)
        evidence.extend(source.current_evidence_refs)
    else:
        raise ValueError(f"unsupported release checklist field: {field_name}")

    return _result(control_id, check_name, status, detail, evidence)


def _result(
    control_id: ReleaseControlId,
    check_name: str,
    status: CheckStatus,
    detail: str,
    evidence_refs: list[ReleaseEvidenceReference],
) -> ReleaseCheckResult:
    return ReleaseCheckResult(
        control_id=control_id,
        check=check_name,
        status=status,
        detail=detail,
        evidence_refs=tuple(evidence_refs),
    )


def _manifest_reference(manifest_hash: str, field_name: str) -> ReleaseEvidenceReference:
    return ReleaseEvidenceReference(
        system="release_assessment_input",
        locator=f"assessment.{field_name}",
        sha256=manifest_hash,
    )
