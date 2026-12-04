"""Deterministic CI/CD controls and authenticated GitHub evidence. @req REQ-006"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Literal

import pytest
from app.cicd.governance import (
    CICDPolicy,
    detect_flaky_tests,
    evaluate_cicd_governance,
)
from app.connectors.github import (
    GitHubAPIError,
    GitHubEvidence,
    GitHubPayload,
    GitHubRestClient,
    TransportResponse,
)
from app.traceability.matrix import (
    TestExecutionCase as ExecutionCase,
)
from app.traceability.matrix import (
    TestExecutionEvidence as ExecutionEvidence,
)

# @req REQ-006

_HEAD = "a" * 40
_POLICY_WORKFLOW = {
    ".github/workflows/tests.yml": """
name: Tests
on:
  pull_request:
permissions:
  contents: read
jobs:
  tests:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
      - run: pytest
""",
}


class FakeGitHubSource:
    """Return fixed API payloads and endpoint failures without network access."""

    def __init__(self) -> None:
        self.payloads = {
            "protection": _payload(
                {
                    "required_status_checks": {
                        "contexts": ["unit-tests", "integration-tests"],
                        "checks": [],
                    },
                    "enforce_admins": {"enabled": True},
                    "required_pull_request_reviews": {
                        "required_approving_review_count": 1,
                        "require_code_owner_reviews": True,
                    },
                },
                "/branches/main/protection",
            ),
            "checks": _payload(
                {
                    "check_runs": [
                        _check_run("unit-tests"),
                        _check_run("integration-tests"),
                    ]
                },
                "/commits/head/check-runs",
            ),
            "statuses": _payload([], "/commits/head/statuses"),
            "rulesets": _payload([], "/rulesets"),
            "audit": _payload([], "/audit-log"),
            "pull_request": _payload(
                {
                    "user": {"id": 10, "type": "User"},
                    "head": {"sha": _HEAD},
                    "base": {"ref": "main"},
                    "merged": False,
                    "merged_by": None,
                    "mergeable": True,
                    "mergeable_state": "clean",
                },
                "/pulls/7",
            ),
            "reviews": _payload(
                [
                    {
                        "user": {"id": 11, "type": "User"},
                        "state": "APPROVED",
                        "submitted_at": "2026-01-01T00:00:00Z",
                        "commit_id": _HEAD,
                    }
                ],
                "/pulls/7/reviews",
            ),
        }
        self.errors: dict[str, GitHubAPIError] = {}

    def _read(self, key: str) -> GitHubPayload:
        if key in self.errors:
            raise self.errors[key]
        return self.payloads[key]

    def get_branch_protection(self, owner: str, repository: str, branch: str) -> GitHubPayload:
        return self._read("protection")

    def get_check_runs(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        return self._read("checks")

    def get_commit_statuses(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        return self._read("statuses")

    def get_rulesets(self, owner: str, repository: str) -> GitHubPayload:
        return self._read("rulesets")

    def get_pull_request(
        self,
        owner: str,
        repository: str,
        pull_number: int,
    ) -> GitHubPayload:
        return self._read("pull_request")

    def get_reviews(self, owner: str, repository: str, pull_number: int) -> GitHubPayload:
        return self._read("reviews")

    def get_audit_log(self, owner: str, repository: str) -> GitHubPayload:
        return self._read("audit")


class FakeTransport:
    """Minimal transport fixture that records requests."""

    def __init__(self, responses: list[TransportResponse]) -> None:
        self.responses = responses
        self.requests: list[tuple[str, Mapping[str, str]]] = []

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> TransportResponse:
        self.requests.append((url, headers))
        return self.responses.pop(0)


def _payload(data: dict[str, object] | list[object], endpoint: str) -> GitHubPayload:
    content = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return GitHubPayload(
        data=data,
        evidence=(
            GitHubEvidence(
                endpoint=endpoint,
                content_hash=f"sha256:{hashlib.sha256(content).hexdigest()}",
            ),
        ),
    )


def _check_run(name: str, *, conclusion: str = "success") -> dict[str, object]:
    return {
        "name": name,
        "head_sha": _HEAD,
        "status": "completed",
        "conclusion": conclusion,
        "started_at": "2026-01-01T00:00:00Z",
        "completed_at": "2026-01-01T00:00:00Z",
        "id": 1 if name == "unit-tests" else 2,
        "app": {"id": 3},
    }


def _history(
    *outcomes: Literal["passed", "failed", "error", "skipped"],
) -> tuple[ExecutionEvidence, ...]:
    return tuple(
        ExecutionEvidence(
            run_id=f"run-{index}",
            commit_sha=_HEAD,
            workflow_ref=".github/workflows/tests.yml",
            junit_evidence_ref=f"sha256:{str(index) * 64}",
            cases=(
                ExecutionCase(
                    name="test_login",
                    test_id="TEST-027",
                    outcome=outcome,
                ),
            ),
        )
        for index, outcome in enumerate(outcomes, start=1)
    )


def _evaluate(
    source: FakeGitHubSource | None = None,
    *,
    history: tuple[ExecutionEvidence, ...] | None = None,
    workflows: Mapping[str, str] | None = None,
):
    return evaluate_cicd_governance(
        source=source or FakeGitHubSource(),
        owner="example-org",
        repository="example-repo",
        branch="main",
        head_sha=_HEAD,
        pull_number=7,
        workflow_files=_POLICY_WORKFLOW if workflows is None else workflows,
        test_history=history if history is not None else _history("passed", "passed"),
    )


# @test TEST-027
def test_flaky_test_detection_requires_mixed_outcomes_on_the_same_commit_and_workflow() -> None:
    passed, flaky, evidence, detail = detect_flaky_tests(_history("passed", "failed"))

    assert passed is False
    assert flaky == (".github/workflows/tests.yml@aaaaaaaaaaaa:TEST-027:test_login",)
    assert len(evidence) == 2
    assert "mixed pass/fail" in detail

    passed, flaky, _, detail = detect_flaky_tests(_history("passed"))
    assert passed is False
    assert len(flaky) == 1
    assert "insufficient run history" in detail


# @test TEST-040
def test_flaky_detection_fails_when_run_history_does_not_repeat_each_test() -> None:
    first = ExecutionEvidence(
        run_id="run-a",
        commit_sha=_HEAD,
        workflow_ref=".github/workflows/tests.yml",
        junit_evidence_ref="sha256:" + "a" * 64,
        cases=(ExecutionCase(name="test_one", test_id="TEST-027", outcome="passed"),),
    )
    second = ExecutionEvidence(
        run_id="run-b",
        commit_sha=_HEAD,
        workflow_ref=".github/workflows/tests.yml",
        junit_evidence_ref="sha256:" + "b" * 64,
        cases=(ExecutionCase(name="test_two", test_id="TEST-028", outcome="passed"),),
    )

    passed, insufficient, _, detail = detect_flaky_tests((first, second))

    assert passed is False
    assert len(insufficient) == 2
    assert "insufficient run history" in detail


# @test TEST-028
def test_complete_ci_governance_report_passes_each_catalog_control() -> None:
    report = _evaluate()

    assert report.status == "pass"
    assert report.authority == "ADVISORY - NOT THE GATE"
    assert {control.status for control in report.controls} == {"pass"}
    assert {control.control_id for control in report.controls} == {
        "CTRL-CUSTOM-013",
        "CTRL-CUSTOM-014",
        "CTRL-CUSTOM-015",
        "CTRL-CUSTOM-016",
        "CTRL-CUSTOM-017",
    }
    assert all(control.evidence for control in report.controls)


# @test TEST-029
def test_required_checks_fail_when_the_exact_unit_check_is_not_protected() -> None:
    source = FakeGitHubSource()
    source.payloads["protection"] = _payload(
        {
            "required_status_checks": {
                "contexts": ["integration-tests"],
                "checks": [],
            },
            "enforce_admins": {"enabled": True},
            "required_pull_request_reviews": {
                "required_approving_review_count": 1,
                "require_code_owner_reviews": True,
            },
        },
        "/branches/main/protection",
    )

    report = _evaluate(source)
    checks = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-014")

    assert checks.status == "fail"
    assert any("not protected: unit-tests" in detail for detail in checks.details)


# @test TEST-030
def test_branch_protection_api_failure_is_fail_closed_with_response_evidence() -> None:
    source = FakeGitHubSource()
    error_evidence = GitHubEvidence(
        endpoint="/branches/main/protection",
        content_hash="sha256:" + "f" * 64,
    )
    source.errors["protection"] = GitHubAPIError(
        endpoint="/branches/main/protection",
        status_code=403,
        evidence=error_evidence,
        reason="forbidden",
    )

    report = _evaluate(source)
    branch_controls = [
        item
        for item in report.controls
        if item.control_id in {"CTRL-CUSTOM-014", "CTRL-CUSTOM-016", "CTRL-CUSTOM-017"}
    ]

    assert all(item.status == "fail" for item in branch_controls)
    assert all(
        any(evidence.content_hash == error_evidence.content_hash for evidence in item.evidence)
        for item in branch_controls
    )


# @test TEST-037
def test_required_checks_fail_when_the_current_head_check_run_failed() -> None:
    source = FakeGitHubSource()
    source.payloads["checks"] = _payload(
        {
            "check_runs": [
                _check_run("unit-tests", conclusion="failure"),
                _check_run("integration-tests"),
            ]
        },
        "/commits/head/check-runs",
    )

    report = _evaluate(source)
    checks = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-014")

    assert checks.status == "fail"
    assert any("missing, pending, or failed: unit-tests" in item for item in checks.details)


# @test TEST-044
def test_newer_pending_check_run_does_not_inherit_an_older_success() -> None:
    source = FakeGitHubSource()
    current = _check_run("unit-tests")
    current["status"] = "in_progress"
    current["conclusion"] = None
    current["started_at"] = "2026-01-02T00:00:00Z"
    source.payloads["checks"] = _payload(
        {
            "check_runs": [
                _check_run("unit-tests"),
                current,
                _check_run("integration-tests"),
            ]
        },
        "/commits/head/check-runs",
    )

    report = _evaluate(source)
    checks = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-014")

    assert checks.status == "fail"
    assert any("missing, pending, or failed: unit-tests" in item for item in checks.details)


# @test TEST-031
def test_gate_bypass_is_reported_for_ruleset_bypass_actors_and_audit_events() -> None:
    source = FakeGitHubSource()
    source.payloads["rulesets"] = _payload(
        [
            {
                "id": 4,
                "name": "main protection",
                "enforcement": "active",
                "bypass_actors": [{"actor_id": 1, "actor_type": "Team", "bypass_mode": "always"}],
            }
        ],
        "/rulesets",
    )
    source.payloads["audit"] = _payload(
        [{"action": "protected_branch.policy_override", "actor_id": 1}],
        "/audit-log",
    )

    report = _evaluate(source)
    bypass = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-016")

    assert bypass.status == "fail"
    assert any("grants bypass" in detail for detail in bypass.details)
    assert any("audit log" in detail for detail in bypass.details)


# @test TEST-043
def test_branch_protection_pull_request_bypass_allowances_fail_the_bypass_control() -> None:
    source = FakeGitHubSource()
    protection = dict(source.payloads["protection"].data)
    review_policy = dict(protection["required_pull_request_reviews"])
    review_policy["bypass_pull_request_allowances"] = {
        "users": [{"id": 21, "login": "bypass-user"}],
        "teams": [],
        "apps": [],
    }
    protection["required_pull_request_reviews"] = review_policy
    source.payloads["protection"] = _payload(protection, "/branches/main/protection")

    report = _evaluate(source)
    bypass = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-016")

    assert bypass.status == "fail"
    assert any("pull-request bypass" in item for item in bypass.details)


# @test TEST-038
def test_merged_pull_request_with_failed_required_check_is_a_bypass_signal() -> None:
    source = FakeGitHubSource()
    source.payloads["checks"] = _payload(
        {
            "check_runs": [
                _check_run("unit-tests", conclusion="failure"),
                _check_run("integration-tests"),
            ]
        },
        "/commits/head/check-runs",
    )
    merged = dict(source.payloads["pull_request"].data)
    merged["merged"] = True
    source.payloads["pull_request"] = _payload(merged, "/pulls/7")

    report = _evaluate(source)
    bypass = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-016")

    assert bypass.status == "fail"
    assert any("merged while a required-check" in item for item in bypass.details)


# @test TEST-032
def test_approval_control_excludes_author_and_stale_reviews() -> None:
    source = FakeGitHubSource()
    source.payloads["reviews"] = _payload(
        [
            {
                "user": {"id": 10, "type": "User"},
                "state": "APPROVED",
                "submitted_at": "2026-01-02T00:00:00Z",
                "commit_id": _HEAD,
            },
            {
                "user": {"id": 11, "type": "User"},
                "state": "APPROVED",
                "submitted_at": "2026-01-01T00:00:00Z",
                "commit_id": "b" * 40,
            },
        ],
        "/pulls/7/reviews",
    )

    report = _evaluate(source)
    approvals = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-017")

    assert approvals.status == "fail"
    assert any("current-head approvals from non-author" in detail for detail in approvals.details)


# @test TEST-042
def test_approval_control_does_not_count_bot_reviewers() -> None:
    source = FakeGitHubSource()
    source.payloads["reviews"] = _payload(
        [
            {
                "user": {"id": 11, "type": "Bot"},
                "state": "APPROVED",
                "submitted_at": "2026-01-01T00:00:00Z",
                "commit_id": _HEAD,
            }
        ],
        "/pulls/7/reviews",
    )

    report = _evaluate(source)
    approvals = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-017")

    assert approvals.status == "fail"
    assert any("current-head approvals from non-author" in item for item in approvals.details)


# @test TEST-039
def test_code_owner_review_must_satisfy_github_mergeability_protection() -> None:
    source = FakeGitHubSource()
    pr_data = dict(source.payloads["pull_request"].data)
    pr_data["mergeable"] = False
    pr_data["mergeable_state"] = "blocked"
    source.payloads["pull_request"] = _payload(pr_data, "/pulls/7")

    report = _evaluate(source)
    approvals = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-017")

    assert approvals.status == "fail"
    assert any("CODEOWNERS and branch-protection" in item for item in approvals.details)


# @test TEST-041
def test_pr_head_or_base_mismatch_fails_check_and_approval_controls() -> None:
    source = FakeGitHubSource()
    pr_data = dict(source.payloads["pull_request"].data)
    pr_data["head"] = {"sha": "b" * 40}
    pr_data["base"] = {"ref": "release"}
    source.payloads["pull_request"] = _payload(pr_data, "/pulls/7")

    report = _evaluate(source)
    affected = [
        item
        for item in report.controls
        if item.control_id in {"CTRL-CUSTOM-014", "CTRL-CUSTOM-017"}
    ]

    assert all(item.status == "fail" for item in affected)
    assert any("base branch does not match" in item for item in affected[0].details)


# @test TEST-033
def test_pipeline_hygiene_flags_unpinned_actions_writable_tokens_and_missing_timeouts() -> None:
    workflows = {
        ".github/workflows/unsafe.yml": """
name: Unsafe
on:
  pull_request_target:
permissions:
  contents: write
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: echo unsafe
"""
    }

    report = _evaluate(workflows=workflows)
    hygiene = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-015")

    assert hygiene.status == "fail"
    assert any("read-only workflow permissions" in detail for detail in hygiene.details)
    assert any("not pinned to a SHA" in detail for detail in hygiene.details)
    assert any(
        "pull_request_target" in detail and "inline shell" in detail for detail in hygiene.details
    )
    assert any("references GitHub secrets" in detail for detail in hygiene.details)
    assert any("timeout-minutes" in detail for detail in hygiene.details)


# @test TEST-034
def test_github_rest_client_hashes_responses_and_sends_token_only_in_authorization_header() -> None:
    transport = FakeTransport(
        [
            TransportResponse(status_code=200, body=b'{"enforce_admins":{"enabled":true}}'),
        ]
    )
    client = GitHubRestClient("test-token", transport=transport)

    result = client.get_branch_protection("example-org", "example-repo", "main")

    assert result.data == {"enforce_admins": {"enabled": True}}
    assert (
        result.evidence[0].content_hash
        == "sha256:" + hashlib.sha256(b'{"enforce_admins":{"enabled":true}}').hexdigest()
    )
    url, headers = transport.requests[0]
    assert url.endswith("/repos/example-org/example-repo/branches/main/protection")
    assert headers["Authorization"] == "Bearer test-token"
    assert "test-token" not in result.model_dump_json()


# @test TEST-035
def test_github_rest_client_rejects_unavailable_or_non_https_api_sources() -> None:
    with pytest.raises(ValueError, match="HTTPS"):
        GitHubRestClient("test-token", api_base_url="http://api.github.com")

    transport = FakeTransport([TransportResponse(status_code=403, body=b'{"message":"denied"}')])
    client = GitHubRestClient("test-token", transport=transport)
    with pytest.raises(GitHubAPIError, match="HTTP 403") as error:
        client.get_branch_protection("example-org", "example-repo", "main")

    assert (
        error.value.evidence.content_hash
        == "sha256:" + hashlib.sha256(b'{"message":"denied"}').hexdigest()
    )


# @test TEST-036
def test_user_check_names_and_approval_minimum_are_enforced_by_policy() -> None:
    with pytest.raises(ValueError, match="must not overlap"):
        CICDPolicy(
            required_unit_checks=("checks",),
            required_integration_checks=("checks",),
        )
    with pytest.raises(ValueError, match="greater than or equal to 1"):
        CICDPolicy(minimum_approvals=0)
