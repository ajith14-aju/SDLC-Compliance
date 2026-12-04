"""Deterministic CI/CD evidence evaluation. @req REQ-006"""

# @req REQ-006

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Literal, Protocol

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from app.connectors.github import GitHubAPIError, GitHubPayload
from app.traceability import TestExecutionEvidence

_ACTION_SHA = re.compile(r"^[^/\s]+/[^/@\s]+(?:/[^@\s]+)*@[0-9a-fA-F]{40}$")
_DOCKER_DIGEST = re.compile(r"^docker://.+@sha256:[0-9a-fA-F]{64}$")
_READ_ONLY_PERMISSION = {"read", "none"}
_FAILURE_OUTCOMES = {"failed", "error"}


class CICDPolicy(BaseModel):
    """Explicit deterministic thresholds for CI and repository protection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    required_unit_checks: tuple[str, ...] = ("unit-tests",)
    required_integration_checks: tuple[str, ...] = ("integration-tests",)
    minimum_approvals: int = Field(default=1, ge=1)
    require_code_owner_reviews: bool = True
    minimum_flake_history_runs: int = Field(default=2, ge=2)
    maximum_job_timeout_minutes: int = Field(default=60, ge=1, le=1440)
    require_pinned_actions: bool = True
    require_explicit_permissions: bool = True
    require_job_timeouts: bool = True
    require_audit_log: bool = True

    @model_validator(mode="after")
    def validate_check_names(self) -> CICDPolicy:
        """Require distinct, exact status-check names for both test categories."""
        for field_name, values in (
            ("required_unit_checks", self.required_unit_checks),
            ("required_integration_checks", self.required_integration_checks),
        ):
            if not values or any(not item.strip() for item in values):
                raise ValueError(f"{field_name} must contain at least one exact check name")
            if len(set(values)) != len(values):
                raise ValueError(f"{field_name} must not contain duplicate check names")
        overlap = set(self.required_unit_checks) & set(self.required_integration_checks)
        if overlap:
            raise ValueError("unit and integration check names must not overlap")
        return self


class CICDEvidence(BaseModel):
    """A content-addressed citation from a CI, repository, API, or policy source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_system: Literal["github_api", "repository_file", "ci_history", "policy"]
    locator: str = Field(min_length=1, max_length=2000)
    content_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class CICDControlResult(BaseModel):
    """Pass/fail result for one catalog control; evidence is mandatory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^CTRL-CUSTOM-0(1[3-7])$")
    title: str = Field(min_length=1)
    status: Literal["pass", "fail"]
    details: tuple[str, ...] = Field(min_length=1)
    evidence: tuple[CICDEvidence, ...] = Field(min_length=1)


class CICDReport(BaseModel):
    """Control-by-control CI/CD evaluation with an explicit advisory authority label."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["pass", "fail"]
    authority: Literal["ADVISORY - NOT THE GATE"] = "ADVISORY - NOT THE GATE"
    controls: tuple[CICDControlResult, ...] = Field(min_length=5, max_length=5)

    @model_validator(mode="after")
    def validate_derived_status(self) -> CICDReport:
        """Ensure the summary status is derived from all individual control results."""
        expected = "pass" if all(control.status == "pass" for control in self.controls) else "fail"
        if self.status != expected:
            raise ValueError("report status must match the individual control results")
        if len({control.control_id for control in self.controls}) != len(self.controls):
            raise ValueError("control IDs must be unique in a report")
        return self


class BranchProtectionVerification(BaseModel):
    """CI gate report for the required governance check and reviewer protection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["pass", "fail"]
    mode: Literal["local", "ci", "server"]
    authority: Literal["ADVISORY - NOT THE GATE", "AUTHORITATIVE - CI GATE"]
    controls: tuple[CICDControlResult, CICDControlResult]

    @model_validator(mode="after")
    def validate_status(self) -> BranchProtectionVerification:
        expected = "pass" if all(item.status == "pass" for item in self.controls) else "fail"
        if self.status != expected:
            raise ValueError("status must match the branch-protection controls")
        if {item.control_id for item in self.controls} != {
            "CTRL-CUSTOM-014",
            "CTRL-CUSTOM-017",
        }:
            raise ValueError("branch-protection report must include checks and reviewer controls")
        return self


class CICDGitHubSource(Protocol):
    """Read-only GitHub data interface consumed by the deterministic evaluator."""

    def get_branch_protection(self, owner: str, repository: str, branch: str) -> GitHubPayload: ...

    def get_check_runs(self, owner: str, repository: str, ref: str) -> GitHubPayload: ...

    def get_commit_statuses(self, owner: str, repository: str, ref: str) -> GitHubPayload: ...

    def get_rulesets(self, owner: str, repository: str) -> GitHubPayload: ...

    def get_pull_request(
        self,
        owner: str,
        repository: str,
        pull_number: int,
    ) -> GitHubPayload: ...

    def get_reviews(self, owner: str, repository: str, pull_number: int) -> GitHubPayload: ...

    def get_audit_log(self, owner: str, repository: str) -> GitHubPayload: ...


def verify_required_branch_protection(
    *,
    source: CICDGitHubSource,
    owner: str,
    repository: str,
    branch: str,
    mode: Literal["local", "ci", "server"] = "local",
    required_check: str = "SDLC Governance / sdlc-check",
    minimum_approvals: int = 1,
) -> BranchProtectionVerification:
    """Verify the exact workflow check and independent review configuration via GitHub API."""
    if not owner.strip() or not repository.strip() or not branch.strip():
        raise ValueError("owner, repository, and branch are required")
    if not required_check.strip() or minimum_approvals < 1:
        raise ValueError("a required check and positive reviewer count are required")

    try:
        payload = source.get_branch_protection(owner, repository, branch)
    except GitHubAPIError as error:
        evidence: tuple[CICDEvidence, ...] = (
            CICDEvidence(
                source_system="github_api",
                locator=error.evidence.endpoint,
                content_hash=error.evidence.content_hash,
            ),
        )
        return _branch_protection_failure(
            evidence,
            f"GitHub branch-protection API unavailable: {error}",
            mode=mode,
        )

    evidence = tuple(
        CICDEvidence(
            source_system="github_api",
            locator=item.endpoint,
            content_hash=item.content_hash,
        )
        for item in payload.evidence
    )
    try:
        if not isinstance(payload.data, dict):
            raise ValueError("branch-protection response must be an object")
        protection = BranchProtection.model_validate(payload.data)
    except (ValidationError, ValueError):
        return _branch_protection_failure(
            evidence,
            "branch-protection response is invalid",
            mode=mode,
        )

    required_contexts = {item.context for item in _required_contexts(protection)}
    checks_pass = required_check in required_contexts
    checks_details = (
        (f"required status check is configured: {required_check}",)
        if checks_pass
        else (f"required status check is not configured: {required_check}",)
    )
    review_policy = protection.required_pull_request_reviews
    reviews_pass = (
        review_policy is not None
        and (review_policy.required_approving_review_count or 0) >= minimum_approvals
        and review_policy.require_code_owner_reviews
    )
    if reviews_pass and review_policy is not None:
        review_details = (
            "branch protection requires "
            f"{review_policy.required_approving_review_count} approvals and CODEOWNERS review",
        )
    elif review_policy is None:
        review_details = ("branch protection does not require pull-request reviews",)
    else:
        review_details = (
            f"branch protection must require at least {minimum_approvals} approval(s) "
            "and CODEOWNERS review",
        )
    controls = (
        CICDControlResult(
            control_id="CTRL-CUSTOM-014",
            title="Require the SDLC governance check",
            status="pass" if checks_pass else "fail",
            details=checks_details,
            evidence=evidence,
        ),
        CICDControlResult(
            control_id="CTRL-CUSTOM-017",
            title="Require independent pull-request reviewers",
            status="pass" if reviews_pass else "fail",
            details=review_details,
            evidence=evidence,
        ),
    )
    return BranchProtectionVerification(
        status="pass" if checks_pass and reviews_pass else "fail",
        mode=mode,
        authority="ADVISORY - NOT THE GATE" if mode == "local" else "AUTHORITATIVE - CI GATE",
        controls=controls,
    )


def _branch_protection_failure(
    evidence: tuple[CICDEvidence, ...],
    reason: str,
    *,
    mode: Literal["local", "ci", "server"],
) -> BranchProtectionVerification:
    checks = CICDControlResult(
        control_id="CTRL-CUSTOM-014",
        title="Require the SDLC governance check",
        status="fail",
        details=(reason,),
        evidence=evidence,
    )
    reviews = CICDControlResult(
        control_id="CTRL-CUSTOM-017",
        title="Require independent pull-request reviewers",
        status="fail",
        details=(reason,),
        evidence=evidence,
    )
    return BranchProtectionVerification(
        status="fail",
        mode=mode,
        authority="ADVISORY - NOT THE GATE" if mode == "local" else "AUTHORITATIVE - CI GATE",
        controls=(checks, reviews),
    )


class RequiredCheck(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    context: str = Field(min_length=1, pattern=r".*\S.*")
    app_id: int | None = None


class RequiredStatusChecks(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    contexts: list[str] | None = None
    checks: list[RequiredCheck] | None = None

    @field_validator("contexts")
    @classmethod
    def reject_blank_contexts(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and any(not item.strip() for item in value):
            raise ValueError("required status contexts must not be blank")
        return value


class EnabledSetting(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    enabled: bool


class ReviewBypassActor(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    id: int | None = None
    login: str | None = None
    slug: str | None = None


class ReviewBypassAllowances(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    users: list[ReviewBypassActor]
    teams: list[ReviewBypassActor]
    apps: list[ReviewBypassActor]


class RequiredReviewProtection(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    required_approving_review_count: int | None = Field(default=None, ge=0)
    require_code_owner_reviews: bool = False
    bypass_pull_request_allowances: ReviewBypassAllowances | None = None


class BranchProtection(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    required_status_checks: RequiredStatusChecks | None = None
    enforce_admins: EnabledSetting | None = None
    required_pull_request_reviews: RequiredReviewProtection | None = None


class CheckRunApp(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    id: int | None = None


class CheckRun(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    name: str = Field(min_length=1)
    head_sha: str = Field(min_length=1)
    status: str
    conclusion: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    id: int | None = None
    app: CheckRunApp | None = None


class CommitStatus(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    context: str = Field(min_length=1)
    state: str
    sha: str = Field(min_length=1)
    updated_at: datetime | None = None


class BypassActor(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    actor_id: int | None = None
    actor_type: str | None = None
    bypass_mode: str | None = None


class RepositoryRuleset(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    id: int
    name: str = Field(min_length=1)
    enforcement: Literal["active", "evaluate", "disabled"]
    bypass_actors: list[BypassActor]


class GitHubUser(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    id: int
    type: str = Field(min_length=1)


class PullRequestHead(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    sha: str = Field(min_length=1)


class PullRequestBase(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    ref: str = Field(min_length=1)


class PullRequest(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    user: GitHubUser
    head: PullRequestHead
    base: PullRequestBase
    merged: bool
    merged_by: GitHubUser | None = None
    mergeable: bool | None = None
    mergeable_state: str | None = None


class PullRequestReview(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    user: GitHubUser
    state: str
    submitted_at: datetime | None = None
    commit_id: str | None = None
    id: int | None = None


def detect_flaky_tests(
    history: Sequence[TestExecutionEvidence],
    *,
    minimum_runs: int = 2,
) -> tuple[bool, tuple[str, ...], tuple[CICDEvidence, ...], str]:
    """Find mixed outcomes for the same test, workflow, and commit across distinct runs."""
    if minimum_runs < 2:
        raise ValueError("minimum_runs must be at least two")
    groups: dict[tuple[str, str], dict[str, dict[str, set[str]]]] = {}
    evidence = _history_evidence(history)
    for execution in history:
        group_key = (execution.workflow_ref, execution.commit_sha.lower())
        tests = groups.setdefault(group_key, {})
        for case in execution.cases:
            if case.outcome == "skipped":
                continue
            test_key = f"{case.test_id}:{case.name}" if case.test_id else case.name
            tests.setdefault(test_key, {}).setdefault(execution.run_id, set()).add(case.outcome)

    all_tests = [
        (group, test_key, outcomes_by_run)
        for group, tests in groups.items()
        for test_key, outcomes_by_run in tests.items()
    ]
    if not all_tests:
        return (
            False,
            (),
            evidence,
            "insufficient run history: no non-skipped test outcomes were supplied",
        )

    flaky: list[str] = []
    insufficient: list[str] = []
    for group, test_key, outcomes_by_run in sorted(all_tests):
        workflow_ref, commit_sha = group
        run_outcomes = {
            run_id: (
                "failed"
                if outcomes.intersection(_FAILURE_OUTCOMES)
                else "passed"
                if "passed" in outcomes
                else "skipped"
            )
            for run_id, outcomes in outcomes_by_run.items()
        }
        rendered_test = f"{workflow_ref}@{commit_sha[:12]}:{test_key}"
        if len(run_outcomes) < minimum_runs:
            insufficient.append(rendered_test)
        elif len({outcome for outcome in run_outcomes.values() if outcome != "skipped"}) > 1:
            flaky.append(rendered_test)
    if flaky:
        if insufficient:
            detail = (
                "mixed pass/fail outcomes were observed; additional tests have insufficient "
                "history: " + ", ".join(insufficient)
            )
        else:
            detail = "mixed pass/fail outcomes were observed"
        return False, tuple(flaky), evidence, detail
    if insufficient:
        return (
            False,
            tuple(insufficient),
            evidence,
            f"insufficient run history for these tests: need {minimum_runs} distinct runs "
            "for the same commit and workflow",
        )
    return True, (), evidence, "no mixed outcomes found in eligible run history"


def evaluate_cicd_governance(
    *,
    source: CICDGitHubSource,
    owner: str,
    repository: str,
    branch: str,
    head_sha: str,
    pull_number: int | None,
    workflow_files: Mapping[str, str],
    test_history: Sequence[TestExecutionEvidence],
    policy: CICDPolicy | None = None,
) -> CICDReport:
    """Evaluate CI history, workflow hygiene, GitHub checks, protection, and approvals."""
    if policy is None:
        policy = CICDPolicy()
    if not owner or not repository or not branch:
        raise ValueError("owner, repository, and branch are required")
    if re.fullmatch(r"[0-9a-fA-F]{40,64}", head_sha) is None:
        raise ValueError("head_sha must be a full Git commit SHA")
    if pull_number is not None and (isinstance(pull_number, bool) or pull_number < 1):
        raise ValueError("pull_number must be a positive integer when provided")

    policy_evidence = _policy_evidence(policy)
    fetched: dict[str, GitHubPayload] = {}
    fetch_errors: dict[str, tuple[GitHubAPIError, ...]] = {}

    def fetch(key: str, operation: object) -> None:
        if not callable(operation):
            raise TypeError("GitHub source operation must be callable")
        try:
            result = operation()
            if not isinstance(result, GitHubPayload):
                raise TypeError("GitHub source returned an invalid payload object")
            fetched[key] = result
        except GitHubAPIError as error:
            fetch_errors[key] = (error,)

    fetch("protection", lambda: source.get_branch_protection(owner, repository, branch))
    fetch("checks", lambda: source.get_check_runs(owner, repository, head_sha))
    fetch("statuses", lambda: source.get_commit_statuses(owner, repository, head_sha))
    fetch("rulesets", lambda: source.get_rulesets(owner, repository))
    fetch("audit", lambda: source.get_audit_log(owner, repository))
    if pull_number is not None:
        fetch("pull_request", lambda: source.get_pull_request(owner, repository, pull_number))
        fetch("reviews", lambda: source.get_reviews(owner, repository, pull_number))

    results = _evaluate_controls(
        fetched=fetched,
        fetch_errors=fetch_errors,
        policy=policy,
        policy_evidence=policy_evidence,
        workflow_files=workflow_files,
        test_history=test_history,
        head_sha=head_sha.lower(),
        branch=branch,
        pull_number=pull_number,
    )
    return CICDReport(
        status="pass" if all(item.status == "pass" for item in results) else "fail",
        controls=results,
    )


def _evaluate_controls(
    *,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    policy: CICDPolicy,
    policy_evidence: CICDEvidence,
    workflow_files: Mapping[str, str],
    test_history: Sequence[TestExecutionEvidence],
    head_sha: str,
    branch: str,
    pull_number: int | None,
) -> tuple[CICDControlResult, ...]:
    flaky_passed, flaky_tests, history_evidence, flaky_detail = detect_flaky_tests(
        test_history,
        minimum_runs=policy.minimum_flake_history_runs,
    )
    flaky_details: tuple[str, ...]
    if not flaky_tests:
        flaky_details = (flaky_detail,)
    elif flaky_detail == "mixed pass/fail outcomes were observed":
        flaky_details = tuple(f"{flaky_detail}: {test}" for test in flaky_tests)
    else:
        flaky_details = (f"{flaky_detail}: {', '.join(flaky_tests)}",)
    flaky_control = _control(
        "CTRL-CUSTOM-013",
        "Detect flaky tests from CI run history",
        flaky_passed,
        flaky_details,
        (policy_evidence, *history_evidence),
    )

    protection, protection_error = _validated_payload(
        "protection",
        fetched,
        fetch_errors,
        BranchProtection,
    )
    pull_request, pull_request_error = _validated_payload(
        "pull_request",
        fetched,
        fetch_errors,
        PullRequest,
        missing_reason=("pull request number is required" if pull_number is None else None),
    )
    pull_request_binding_error = _pull_request_binding_error(
        pull_request,
        expected_branch=branch,
        expected_head_sha=head_sha,
    )
    if pull_request_binding_error is not None:
        pull_request_error = pull_request_binding_error
    check_runs, checks_error = _validated_list_payload(
        "checks",
        fetched,
        fetch_errors,
        "check_runs",
        CheckRun,
    )
    statuses, statuses_error = _validated_list_payload(
        "statuses",
        fetched,
        fetch_errors,
        None,
        CommitStatus,
    )
    required_check_control = _evaluate_required_checks(
        policy=policy,
        policy_evidence=policy_evidence,
        protection=protection,
        check_runs=check_runs,
        statuses=statuses,
        protection_error=protection_error,
        checks_error=checks_error,
        statuses_error=statuses_error,
        pull_request_binding_error=(
            pull_request_binding_error if pull_number is not None else None
        ),
        fetched=fetched,
        fetch_errors=fetch_errors,
        head_sha=head_sha,
    )

    hygiene_details, workflow_evidence = _check_pipeline_hygiene(
        workflow_files,
        policy=policy,
    )
    hygiene_control = _control(
        "CTRL-CUSTOM-015",
        "Enforce pipeline hygiene",
        not hygiene_details,
        hygiene_details or ("all supplied workflows satisfy the deterministic hygiene rules",),
        (policy_evidence, *workflow_evidence),
    )

    rulesets, rulesets_error = _validated_list_payload(
        "rulesets",
        fetched,
        fetch_errors,
        None,
        RepositoryRuleset,
    )
    audit_events, audit_error = _validated_list_payload(
        "audit",
        fetched,
        fetch_errors,
        None,
        AuditEvent,
    )
    review_items, reviews_error = _validated_list_payload(
        "reviews",
        fetched,
        fetch_errors,
        None,
        PullRequestReview,
        missing_reason=("pull request number is required" if pull_number is None else None),
    )

    approval_control = _evaluate_approvals(
        policy=policy,
        policy_evidence=policy_evidence,
        protection=protection,
        pull_request=pull_request,
        reviews=review_items,
        protection_error=protection_error,
        pull_request_error=pull_request_error,
        reviews_error=reviews_error,
        fetched=fetched,
        fetch_errors=fetch_errors,
        pull_number=pull_number,
        head_sha=head_sha,
    )
    bypass_control = _evaluate_bypass_protection(
        policy=policy,
        policy_evidence=policy_evidence,
        protection=protection,
        rulesets=rulesets,
        audit_events=audit_events,
        pull_request=pull_request,
        protection_error=protection_error,
        rulesets_error=rulesets_error,
        audit_error=audit_error,
        pull_request_error=pull_request_error,
        fetched=fetched,
        fetch_errors=fetch_errors,
        required_check_control=required_check_control,
        approval_control=approval_control,
    )
    return (
        flaky_control,
        required_check_control,
        hygiene_control,
        bypass_control,
        approval_control,
    )


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    action: str = Field(min_length=1)
    actor_id: int | None = None
    created_at: datetime | None = None


def _pull_request_binding_error(
    pull_request: PullRequest | None,
    *,
    expected_branch: str,
    expected_head_sha: str,
) -> str | None:
    if pull_request is None:
        return None
    if pull_request.base.ref != expected_branch:
        return "pull request base branch does not match the branch-protection query"
    if pull_request.head.sha.lower() != expected_head_sha:
        return "pull request head does not match the checked commit SHA"
    return None


def _evaluate_required_checks(
    *,
    policy: CICDPolicy,
    policy_evidence: CICDEvidence,
    protection: BranchProtection | None,
    check_runs: tuple[CheckRun, ...] | None,
    statuses: tuple[CommitStatus, ...] | None,
    protection_error: str | None,
    checks_error: str | None,
    statuses_error: str | None,
    pull_request_binding_error: str | None,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    head_sha: str,
) -> CICDControlResult:
    details: list[str] = []
    if protection_error:
        details.append(protection_error)
    if checks_error:
        details.append(checks_error)
    if statuses_error:
        details.append(statuses_error)
    if pull_request_binding_error:
        details.append(pull_request_binding_error)
    required = _required_contexts(protection)
    expected_names = (*policy.required_unit_checks, *policy.required_integration_checks)
    if protection is not None and protection.required_status_checks is None:
        details.append("branch protection does not require status checks")
    for name in expected_names:
        applicable = [item for item in required if item.context == name]
        if not applicable:
            details.append(f"required status context is not protected: {name}")
            continue
        if check_runs is None or statuses is None:
            continue
        if not all(
            _check_context_passes(
                name,
                expected,
                check_runs,
                statuses,
                head_sha,
            )
            for expected in applicable
        ):
            details.append(f"required status check is missing, pending, or failed: {name}")
    evidence = _evidence_for(
        policy_evidence,
        ("protection", "checks", "statuses"),
        fetched,
        fetch_errors,
    )
    return _control(
        "CTRL-CUSTOM-014",
        "Require passing unit and integration checks",
        not details,
        details or ("all configured unit and integration checks are required and passing",),
        evidence,
    )


def _required_contexts(protection: BranchProtection | None) -> tuple[RequiredCheck, ...]:
    if protection is None or protection.required_status_checks is None:
        return ()
    result = [
        RequiredCheck(context=context)
        for context in protection.required_status_checks.contexts or ()
    ]
    result.extend(protection.required_status_checks.checks or ())
    return tuple(result)


def _check_context_passes(
    name: str,
    required: RequiredCheck,
    check_runs: tuple[CheckRun, ...],
    statuses: tuple[CommitStatus, ...],
    head_sha: str,
) -> bool:
    matching_runs = [
        run
        for run in check_runs
        if run.name == name
        and run.head_sha.lower() == head_sha
        and (required.app_id is None or (run.app is not None and run.app.id == required.app_id))
    ]
    if matching_runs:
        latest = max(
            matching_runs,
            key=lambda run: (run.started_at or run.completed_at or "", run.id or 0),
        )
        return latest.status == "completed" and latest.conclusion == "success"
    if required.app_id is not None:
        return False
    matching_statuses = [
        item for item in statuses if item.context == name and item.sha.lower() == head_sha
    ]
    if not matching_statuses:
        return False
    latest_status = max(
        matching_statuses,
        key=lambda item: (item.updated_at.isoformat() if item.updated_at is not None else "",),
    )
    return latest_status.state == "success"


def _evaluate_approvals(
    *,
    policy: CICDPolicy,
    policy_evidence: CICDEvidence,
    protection: BranchProtection | None,
    pull_request: PullRequest | None,
    reviews: tuple[PullRequestReview, ...] | None,
    protection_error: str | None,
    pull_request_error: str | None,
    reviews_error: str | None,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    pull_number: int | None,
    head_sha: str,
) -> CICDControlResult:
    details: list[str] = []
    if protection_error:
        details.append(protection_error)
    if pull_request_error:
        details.append(pull_request_error)
    if reviews_error:
        details.append(reviews_error)
    if protection is not None:
        review_policy = protection.required_pull_request_reviews
        if review_policy is None:
            details.append("branch protection does not require pull-request reviews")
        else:
            required_count = review_policy.required_approving_review_count
            if required_count is None or required_count < policy.minimum_approvals:
                details.append(
                    "branch protection approval count is below the configured minimum "
                    f"of {policy.minimum_approvals}"
                )
            if policy.require_code_owner_reviews and not review_policy.require_code_owner_reviews:
                details.append("branch protection does not require CODEOWNERS reviews")
    if pull_number is None:
        details.append("pull request number is required")
    if pull_request is not None and reviews is not None:
        approver_ids = _current_human_approvers(reviews, pull_request, head_sha)
        if len(approver_ids) < policy.minimum_approvals:
            details.append(
                f"current-head approvals from non-author human reviewers: {len(approver_ids)}; "
                f"required: {policy.minimum_approvals}"
            )
        if policy.require_code_owner_reviews and (
            pull_request.mergeable is not True or pull_request.mergeable_state != "clean"
        ):
            details.append(
                "GitHub does not report the PR as cleanly mergeable under the configured "
                "CODEOWNERS and branch-protection rules"
            )
    evidence = _evidence_for(
        policy_evidence,
        ("protection", "pull_request", "reviews"),
        fetched,
        fetch_errors,
    )
    return _control(
        "CTRL-CUSTOM-017",
        "Require independent pull-request approvals",
        not details,
        details or ("required independent approvals and CODEOWNERS protection are present",),
        evidence,
    )


def _current_human_approvers(
    reviews: tuple[PullRequestReview, ...],
    pull_request: PullRequest,
    head_sha: str,
) -> set[int]:
    latest_by_user: dict[int, PullRequestReview] = {}
    for review in reviews:
        if review.submitted_at is None:
            continue
        previous = latest_by_user.get(review.user.id)
        if previous is None or (
            previous.submitted_at is not None
            and (review.submitted_at, review.id or 0) > (previous.submitted_at, previous.id or 0)
        ):
            latest_by_user[review.user.id] = review
    return {
        reviewer_id
        for reviewer_id, review in latest_by_user.items()
        if reviewer_id != pull_request.user.id
        and review.user.type.casefold() == "user"
        and review.state.upper() == "APPROVED"
        and review.commit_id is not None
        and review.commit_id.lower() == head_sha
    }


def _evaluate_bypass_protection(
    *,
    policy: CICDPolicy,
    policy_evidence: CICDEvidence,
    protection: BranchProtection | None,
    rulesets: tuple[RepositoryRuleset, ...] | None,
    audit_events: tuple[AuditEvent, ...] | None,
    pull_request: PullRequest | None,
    protection_error: str | None,
    rulesets_error: str | None,
    audit_error: str | None,
    pull_request_error: str | None,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    required_check_control: CICDControlResult,
    approval_control: CICDControlResult,
) -> CICDControlResult:
    details: list[str] = []
    for error in (protection_error, rulesets_error):
        if error:
            details.append(error)
    if policy.require_audit_log and audit_error:
        details.append(audit_error)
    if protection is not None:
        if protection.enforce_admins is None or not protection.enforce_admins.enabled:
            details.append("branch protection does not enforce rules for administrators")
        review_policy = protection.required_pull_request_reviews
        if review_policy is not None and review_policy.bypass_pull_request_allowances is not None:
            allowances = review_policy.bypass_pull_request_allowances
            bypass_count = len(allowances.users) + len(allowances.teams) + len(allowances.apps)
            if bypass_count:
                details.append(
                    f"branch protection grants pull-request bypass to {bypass_count} actor(s)"
                )
    if rulesets is not None:
        active = [ruleset for ruleset in rulesets if ruleset.enforcement == "active"]
        for ruleset in active:
            if ruleset.bypass_actors:
                details.append(
                    f"active ruleset {ruleset.name!r} grants bypass to "
                    f"{len(ruleset.bypass_actors)} actor(s)"
                )
    if policy.require_audit_log and audit_events is not None:
        bypass_actions = [
            event.action
            for event in audit_events
            if "bypass" in event.action.casefold() or "policy_override" in event.action.casefold()
        ]
        if bypass_actions:
            details.append(
                "GitHub audit log contains branch-policy bypass or override events: "
                + ", ".join(sorted(set(bypass_actions)))
            )
    if pull_request_error:
        details.append(pull_request_error)
    if (
        pull_request is not None
        and pull_request.merged
        and (required_check_control.status == "fail" or approval_control.status == "fail")
    ):
        details.append("pull request was merged while a required-check or approval control failed")
    evidence = _evidence_for(
        policy_evidence,
        ("protection", "rulesets", "audit", "pull_request"),
        fetched,
        fetch_errors,
    )
    return _control(
        "CTRL-CUSTOM-016",
        "Prevent and detect gate bypass",
        not details,
        details or ("admin enforcement is active and no configured or observed bypass exists",),
        evidence,
    )


def _check_pipeline_hygiene(
    workflow_files: Mapping[str, str],
    *,
    policy: CICDPolicy,
) -> tuple[tuple[str, ...], tuple[CICDEvidence, ...]]:
    details: list[str] = []
    citations: list[CICDEvidence] = []
    if not workflow_files:
        details.append("no workflow files were supplied")
    for path, content in sorted(workflow_files.items()):
        file_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        citations.append(
            CICDEvidence(
                source_system="repository_file",
                locator=path,
                content_hash=f"sha256:{file_hash}",
            )
        )
        try:
            document = yaml.safe_load(content)
        except yaml.YAMLError:
            details.append(f"{path}: invalid workflow YAML")
            continue
        if not isinstance(document, dict):
            details.append(f"{path}: workflow root must be a YAML mapping")
            continue
        jobs = document.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            details.append(f"{path}: workflow has no jobs")
            continue

        top_permissions = document.get("permissions")
        top_permissions_valid = _valid_permissions(top_permissions)
        if policy.require_explicit_permissions and not top_permissions_valid:
            details.append(f"{path}: explicit read-only workflow permissions are required")
        trigger_config = document.get("on", document.get(True))
        pull_request_target = isinstance(trigger_config, dict) and (
            "pull_request_target" in trigger_config
        )
        if pull_request_target and _references_github_secret(document):
            details.append(f"{path}: pull_request_target workflow references GitHub secrets")
        for job_name, job in sorted(jobs.items(), key=lambda item: str(item[0])):
            if not isinstance(job_name, str):
                details.append(f"{path}: job names must be strings")
                continue
            if not isinstance(job, dict):
                details.append(f"{path}: job {job_name!r} must be a YAML mapping")
                continue
            job_permissions = job.get("permissions")
            if job_permissions is not None and not _valid_permissions(job_permissions):
                details.append(f"{path}: job {job_name!r} grants non-read-only permissions")
            if (
                policy.require_explicit_permissions
                and not top_permissions_valid
                and not _valid_permissions(job_permissions)
            ):
                details.append(f"{path}: job {job_name!r} has no explicit read-only permissions")
            if policy.require_job_timeouts:
                timeout = job.get("timeout-minutes")
                if (
                    isinstance(timeout, bool)
                    or not isinstance(timeout, int)
                    or timeout < 1
                    or timeout > policy.maximum_job_timeout_minutes
                ):
                    details.append(
                        f"{path}: job {job_name!r} needs timeout-minutes between 1 and "
                        f"{policy.maximum_job_timeout_minutes}"
                    )
            if job.get("continue-on-error") is True:
                details.append(f"{path}: job {job_name!r} suppresses its failure")
            job_uses = job.get("uses")
            if job_uses is not None and policy.require_pinned_actions:
                if not isinstance(job_uses, str) or not _is_pinned_action(job_uses):
                    details.append(f"{path}: reusable workflow job {job_name!r} is not immutable")
            if pull_request_target:
                if job.get("secrets") == "inherit":
                    details.append(f"{path}: pull_request_target job {job_name!r} inherits secrets")
                if job.get("environment") is not None:
                    details.append(
                        f"{path}: pull_request_target job {job_name!r} uses a protected environment"
                    )
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                details.append(f"{path}: job {job_name!r} steps must be a YAML list")
                continue
            for index, step in enumerate(steps, start=1):
                if not isinstance(step, dict):
                    details.append(f"{path}: job {job_name!r} step {index} is invalid")
                    continue
                uses = step.get("uses")
                if uses is not None and policy.require_pinned_actions:
                    if not isinstance(uses, str) or not _is_pinned_action(uses):
                        details.append(
                            f"{path}: job {job_name!r} step {index} action is not pinned to a SHA"
                        )
                if step.get("continue-on-error") is True:
                    details.append(f"{path}: job {job_name!r} step {index} suppresses its failure")
                if pull_request_target and "run" in step:
                    details.append(
                        f"{path}: pull_request_target job {job_name!r} executes inline shell"
                    )
    return tuple(sorted(set(details))), tuple(citations)


def _valid_permissions(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    return all(
        isinstance(permission, str)
        and isinstance(level, str)
        and level.casefold() in _READ_ONLY_PERMISSION
        for permission, level in value.items()
    )


def _references_github_secret(value: object) -> bool:
    if isinstance(value, str):
        return re.search(r"\$\{\{\s*secrets\.", value, flags=re.IGNORECASE) is not None
    if isinstance(value, Mapping):
        return any(_references_github_secret(item) for item in value.values())
    if isinstance(value, list):
        return any(_references_github_secret(item) for item in value)
    return False


def _is_pinned_action(value: str) -> bool:
    if value.startswith("./"):
        return True
    return _ACTION_SHA.fullmatch(value) is not None or _DOCKER_DIGEST.fullmatch(value) is not None


def _validated_payload[T: BaseModel](
    key: str,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    model: type[T],
    *,
    missing_reason: str | None = None,
) -> tuple[T | None, str | None]:
    if key in fetch_errors:
        return None, _format_api_errors(fetch_errors[key])
    payload = fetched.get(key)
    if payload is None:
        return None, missing_reason or f"{key} evidence is unavailable"
    try:
        return model.model_validate(payload.data), None
    except ValidationError:
        return None, f"{key} response did not match the required GitHub API schema"


def _validated_list_payload[T: BaseModel](
    key: str,
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
    list_key: str | None,
    model: type[T],
    *,
    missing_reason: str | None = None,
) -> tuple[tuple[T, ...] | None, str | None]:
    if key in fetch_errors:
        return None, _format_api_errors(fetch_errors[key])
    payload = fetched.get(key)
    if payload is None:
        return None, missing_reason or f"{key} evidence is unavailable"
    data: object = payload.data
    if list_key is not None:
        if not isinstance(data, dict):
            return None, f"{key} response did not match the required GitHub API schema"
        data = data.get(list_key)
    if not isinstance(data, list):
        return None, f"{key} response did not match the required GitHub API schema"
    try:
        adapter: TypeAdapter[T] = TypeAdapter(model)
        return tuple(adapter.validate_python(item) for item in data), None
    except ValidationError:
        return None, f"{key} response did not match the required GitHub API schema"


def _evidence_for(
    policy_evidence: CICDEvidence,
    keys: Sequence[str],
    fetched: Mapping[str, GitHubPayload],
    fetch_errors: Mapping[str, tuple[GitHubAPIError, ...]],
) -> tuple[CICDEvidence, ...]:
    result = [policy_evidence]
    for key in keys:
        payload = fetched.get(key)
        if payload is not None:
            result.extend(_api_citations(payload))
        for error in fetch_errors.get(key, ()):
            result.append(_api_error_citation(error))
    return tuple(dict.fromkeys(result))


def _api_citations(payload: GitHubPayload) -> tuple[CICDEvidence, ...]:
    return tuple(
        CICDEvidence(
            source_system="github_api",
            locator=item.endpoint,
            content_hash=item.content_hash,
        )
        for item in payload.evidence
    )


def _api_error_citation(error: GitHubAPIError) -> CICDEvidence:
    return CICDEvidence(
        source_system="github_api",
        locator=error.endpoint,
        content_hash=error.evidence.content_hash,
    )


def _history_evidence(history: Sequence[TestExecutionEvidence]) -> tuple[CICDEvidence, ...]:
    if not history:
        empty_hash = hashlib.sha256(b"[]").hexdigest()
        return (
            CICDEvidence(
                source_system="ci_history",
                locator="no CI test history supplied",
                content_hash=f"sha256:{empty_hash}",
            ),
        )
    return tuple(
        CICDEvidence(
            source_system="ci_history",
            locator=execution.run_id,
            content_hash=execution.junit_evidence_ref,
        )
        for execution in sorted(history, key=lambda item: (item.run_id, item.workflow_ref))
    )


def _policy_evidence(policy: CICDPolicy) -> CICDEvidence:
    serialized = json.dumps(
        policy.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return CICDEvidence(
        source_system="policy",
        locator="cicd-policy",
        content_hash=f"sha256:{hashlib.sha256(serialized).hexdigest()}",
    )


def _control(
    control_id: str,
    title: str,
    passed: bool,
    details: Sequence[str],
    evidence: Sequence[CICDEvidence],
) -> CICDControlResult:
    return CICDControlResult(
        control_id=control_id,
        title=title,
        status="pass" if passed else "fail",
        details=tuple(details),
        evidence=tuple(dict.fromkeys(evidence)),
    )


def _format_api_errors(errors: tuple[GitHubAPIError, ...]) -> str:
    return "; ".join(
        f"GitHub evidence unavailable for {error.endpoint}"
        + (f" (HTTP {error.status_code})" if error.status_code is not None else "")
        for error in errors
    )
