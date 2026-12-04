"""Operational controls, risk-based audit scoping, and remediation tests. @req REQ-029"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, datetime
from typing import Literal

import pytest
from app.audit.operations import (
    AuditControlResult,
    OperationsEvidence,
    OperationsPolicy,
    evaluate_operational_controls,
)
from app.audit.remediation import RemediationRequest, plan_remediations
from app.audit.scoping import AuditRisk, calculate_audit_scope
from app.cicd.governance import CICDControlResult, CICDEvidence
from app.connectors.github import (
    GitHubAPIError,
    GitHubEvidence,
    GitHubPayload,
    GitHubRestClient,
    TransportResponse,
)

_HASH = "a" * 64


class FakeOperationsSource:
    """Return deterministic deployment and collaborator API payloads."""

    def __init__(
        self,
        deployments: list[object] | None = None,
        collaborators: list[object] | None = None,
        *,
        deployment_error: bool = False,
    ) -> None:
        self.deployments = GitHubPayload(
            data=[] if deployments is None else deployments,
            evidence=(
                GitHubEvidence(
                    endpoint="/repos/acme/app/deployments",
                    content_hash=f"sha256:{_HASH}",
                ),
            ),
        )
        self.collaborators = GitHubPayload(
            data=[] if collaborators is None else collaborators,
            evidence=(
                GitHubEvidence(
                    endpoint="/repos/acme/app/collaborators",
                    content_hash=f"sha256:{_HASH}",
                ),
            ),
        )
        self.deployment_error = deployment_error

    def get_deployments(self, owner: str, repository: str) -> GitHubPayload:
        if self.deployment_error:
            raise GitHubAPIError(
                endpoint="/repos/acme/app/deployments",
                status_code=403,
                evidence=self.deployments.evidence[0],
                reason="permission denied",
            )
        return self.deployments

    def get_collaborators(self, owner: str, repository: str) -> GitHubPayload:
        return self.collaborators


class FakeOwnerVerifier:
    def __init__(self, verified: frozenset[str] = frozenset({"oidc:example:owner"})) -> None:
        self.verified = verified

    def is_verified_human(self, principal_id: str) -> bool:
        return principal_id in self.verified


class FakeTransport:
    def __init__(self) -> None:
        self.urls: list[str] = []
        self.headers: list[Mapping[str, str]] = []

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> TransportResponse:
        self.urls.append(url)
        self.headers.append(headers)
        return TransportResponse(status_code=200, body=b"[]")


def _bypass(status: Literal["pass", "fail"] = "pass") -> CICDControlResult:
    return CICDControlResult(
        control_id="CTRL-CUSTOM-016",
        title="Prevent and detect gate bypass",
        status=status,
        details=("branch protections were read and no bypass was observed",),
        evidence=(
            CICDEvidence(
                source_system="github_api",
                locator="/repos/acme/app/branches/main/protection",
                content_hash=f"sha256:{_HASH}",
            ),
        ),
    )


def _deployment(
    *,
    deployment_id: int,
    creator_type: str = "User",
    app: dict[str, str] | None = None,
    environment: str = "production",
) -> dict[str, object]:
    return {
        "id": deployment_id,
        "environment": environment,
        "created_at": "2026-12-03T08:00:00Z",
        "creator": {"id": 29, "login": "operator", "type": creator_type},
        "performed_via_github_app": app,
    }


def _collaborator(user_id: int, role: str) -> dict[str, object]:
    roles = ("pull", "triage", "push", "maintain", "admin")
    permissions = {name: name == role for name in roles}
    return {"id": user_id, "permissions": permissions}


def test_operations_report_detects_manual_deployments_and_excessive_roles() -> None:
    report = evaluate_operational_controls(
        source=FakeOperationsSource(
            deployments=[_deployment(deployment_id=100)],
            collaborators=[_collaborator(17, "admin"), _collaborator(18, "push")],
        ),
        owner="acme",
        repository="app",
        gate_bypass=_bypass(),
    )

    manual = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-031")
    permissions = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-032")
    assert report.status == "fail"
    assert manual.status == "fail"
    assert "manual deployment 100" in manual.details[0]
    assert permissions.status == "fail"
    assert "GitHub user ID 17" in permissions.details[0]
    assert all(item.evidence for item in report.controls)
    assert report.authority == "ADVISORY - NOT THE GATE"


def test_automated_deployment_and_explicit_admin_ceiling_can_pass() -> None:
    report = evaluate_operational_controls(
        source=FakeOperationsSource(
            deployments=[
                _deployment(
                    deployment_id=101,
                    creator_type="Bot",
                    app={"slug": "github-actions"},
                )
            ],
            collaborators=[_collaborator(19, "admin")],
        ),
        owner="acme",
        repository="app",
        gate_bypass=_bypass(),
        policy=OperationsPolicy(maximum_repository_permission="admin"),
    )

    assert report.status == "pass"
    assert {item.status for item in report.controls} == {"pass"}


def test_unknown_production_deployment_origin_is_unavailable_not_pass() -> None:
    report = evaluate_operational_controls(
        source=FakeOperationsSource(
            deployments=[
                _deployment(
                    deployment_id=102,
                    creator_type="Bot",
                    app={"slug": "unknown-deployer"},
                )
            ]
        ),
        owner="acme",
        repository="app",
        gate_bypass=_bypass(),
    )
    manual = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-031")

    assert report.status == "fail"
    assert manual.status == "unavailable"
    assert "unverified execution origin" in manual.details[0]


def test_missing_deployment_api_permission_is_unavailable() -> None:
    report = evaluate_operational_controls(
        source=FakeOperationsSource(deployment_error=True),
        owner="acme",
        repository="app",
        gate_bypass=_bypass(),
    )

    manual = next(item for item in report.controls if item.control_id == "CTRL-CUSTOM-031")
    assert report.status == "fail"
    assert manual.status == "unavailable"
    assert "permission denied" in manual.details[0]


def test_risk_scope_weights_failed_controls_and_orders_by_score() -> None:
    high_risk = AuditRisk(
        risk_id="access",
        area="access",
        description="Privileged account changes need review.",
        likelihood=3,
        impact=4,
        prior_findings=2,
        recent_changes=1,
        evidence_gaps=1,
        related_control_ids=("CTRL-CUSTOM-032",),
        evidence_refs=(f"sha256:{_HASH}",),
    )
    low_risk = AuditRisk(
        risk_id="documentation",
        area="change_management",
        description="Routine documentation updates.",
        likelihood=1,
        impact=1,
        evidence_refs=(f"sha256:{_HASH}",),
    )
    failed_permission = AuditControlResult(
        control_id="CTRL-CUSTOM-032",
        title="Detect excessive repository permissions",
        status="fail",
        details=("unapproved admin role",),
        evidence=(
            OperationsEvidence(
                source_system="github_api",
                locator="/repos/acme/app/collaborators",
                content_hash=f"sha256:{_HASH}",
            ),
        ),
    )
    scope = calculate_audit_scope(
        (low_risk, high_risk),
        (_bypass(), failed_permission),
        as_of=date(2026, 12, 3),
    )

    assert [item.risk_id for item in scope.items] == ["access", "documentation"]
    assert scope.items[0].risk_score == 75
    assert scope.items[0].audit_depth == "full_review"
    assert "failed linked controls add 10 points" in scope.items[0].rationale


def test_remediation_plans_severity_sla_and_named_verified_owner() -> None:
    request = RemediationRequest(
        finding_id="finding-1",
        control_id="CTRL-CUSTOM-031",
        summary="Remove manual production deploy path.",
        severity="high",
        owner_principal_id="oidc:example:owner",
        opened_on=date(2026, 12, 1),
        evidence_refs=(f"sha256:{_HASH}",),
    )
    plan = plan_remediations(
        (request,),
        as_of=date(2026, 12, 8),
        owner_verifier=FakeOwnerVerifier(),
    )

    item = plan.items[0]
    assert item.owner_principal_id == "oidc:example:owner"
    assert item.sla_days == 7
    assert item.due_on == date(2026, 12, 8)
    assert item.timeline_status == "due_today"


def test_remediation_requires_a_verified_human_owner() -> None:
    request = RemediationRequest(
        finding_id="finding-2",
        control_id="CTRL-CUSTOM-032",
        summary="Reduce excess collaborator permission.",
        severity="critical",
        owner_principal_id="oidc:example:unknown",
        opened_on=date(2026, 12, 1),
        evidence_refs=(f"sha256:{_HASH}",),
    )

    with pytest.raises(ValueError, match="not a verified human"):
        plan_remediations(
            (request,),
            as_of=date(2026, 12, 2),
            owner_verifier=FakeOwnerVerifier(),
        )


def test_naive_deployment_timestamps_are_rejected() -> None:
    deployment = _deployment(deployment_id=103)
    deployment["created_at"] = datetime(2026, 12, 3, 8)
    source = FakeOperationsSource(deployments=[deployment])

    with pytest.raises(ValueError, match="timezone"):
        evaluate_operational_controls(
            source=source,
            owner="acme",
            repository="app",
            gate_bypass=_bypass(),
        )


def test_github_connector_reads_deployments_and_collaborators_without_mutations() -> None:
    transport = FakeTransport()
    client = GitHubRestClient("test-token", transport=transport)

    deployments = client.get_deployments("acme", "app")
    collaborators = client.get_collaborators("acme", "app")

    assert deployments.data == []
    assert collaborators.data == []
    assert len(deployments.evidence) == 1
    assert len(collaborators.evidence) == 1
    assert "/repos/acme/app/deployments" in transport.urls[0]
    assert "/repos/acme/app/collaborators" in transport.urls[1]
    assert all(headers["Authorization"] == "Bearer test-token" for headers in transport.headers)
