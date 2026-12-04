"""Gate-bypass, manual-deployment, and excessive-permission controls. @req REQ-029"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Literal, Protocol, Self

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.cicd.governance import CICDControlResult, CICDEvidence
from app.connectors.github import GitHubAPIError, GitHubEvidence, GitHubPayload

RepositoryPermission = Literal["pull", "triage", "push", "maintain", "admin"]
_PERMISSION_RANK: dict[RepositoryPermission, int] = {
    "pull": 0,
    "triage": 1,
    "push": 2,
    "maintain": 3,
    "admin": 4,
}


class OperationsEvidence(BaseModel):
    """Content hash for one policy or GitHub system-of-record response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_system: Literal["github_api", "policy", "repository_file", "ci_history"]
    locator: str = Field(min_length=1, max_length=2000)
    content_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class OperationsPolicy(BaseModel):
    """Explicit thresholds for deployment origin and effective repository roles."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protected_environments: tuple[str, ...] = ("production", "prod")
    maximum_repository_permission: RepositoryPermission = "push"

    @model_validator(mode="after")
    def requires_distinct_environments(self) -> Self:
        normalized = [value.strip().casefold() for value in self.protected_environments]
        if any(not value for value in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("protected environments must be non-empty and unique")
        return self


class DeploymentActor(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    id: int | None = Field(default=None, ge=1)
    login: str = Field(min_length=1)
    type: str = Field(min_length=1)


class DeploymentApp(BaseModel):
    model_config = ConfigDict(extra="allow", frozen=True)

    slug: str = Field(min_length=1)


class GitHubDeployment(BaseModel):
    """Validated GitHub deployment record used to classify its execution origin."""

    model_config = ConfigDict(extra="allow", frozen=True)

    id: int = Field(ge=1)
    environment: str = Field(min_length=1)
    created_at: datetime
    creator: DeploymentActor
    performed_via_github_app: DeploymentApp | None = None

    @model_validator(mode="after")
    def requires_aware_timestamp(self) -> Self:
        if self.created_at.tzinfo is None or self.created_at.utcoffset() is None:
            raise ValueError("deployment timestamp must include a timezone")
        return self


class CollaboratorPermissions(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pull: bool | None = None
    triage: bool | None = None
    push: bool | None = None
    maintain: bool | None = None
    admin: bool | None = None

    @model_validator(mode="after")
    def requires_permission_evidence(self) -> Self:
        if not any(
            value is True
            for value in (self.pull, self.triage, self.push, self.maintain, self.admin)
        ):
            raise ValueError("collaborator permission snapshot has no effective role")
        return self

    @property
    def highest_role(self) -> RepositoryPermission:
        """Return the highest GitHub repository role shown in the snapshot."""
        for role in ("admin", "maintain", "push", "triage", "pull"):
            if getattr(self, role) is True:
                return role
        raise ValueError("collaborator permission snapshot has no effective role")


class GitHubCollaborator(BaseModel):
    """GitHub collaborator keyed by immutable numeric user ID, not login/email."""

    model_config = ConfigDict(extra="allow", frozen=True)

    id: int = Field(ge=1)
    permissions: CollaboratorPermissions


class AuditControlResult(BaseModel):
    """Pass/fail/unavailable result with source-of-record citations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: Literal["CTRL-CUSTOM-016", "CTRL-CUSTOM-031", "CTRL-CUSTOM-032"]
    title: str = Field(min_length=1)
    status: Literal["pass", "fail", "unavailable"]
    details: tuple[str, ...] = Field(min_length=1)
    evidence: tuple[OperationsEvidence, ...] = Field(min_length=1)


class OperationsReport(BaseModel):
    """Operational risk controls; this report is always advisory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["pass", "fail"]
    authority: Literal["ADVISORY - NOT THE GATE"] = "ADVISORY - NOT THE GATE"
    controls: tuple[AuditControlResult, ...] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def derives_report_status(self) -> Self:
        expected = "pass" if all(item.status == "pass" for item in self.controls) else "fail"
        if self.status != expected:
            raise ValueError("operations report status must match its control results")
        if len({item.control_id for item in self.controls}) != len(self.controls):
            raise ValueError("operations report control IDs must be unique")
        return self


class RepositoryOperationsSource(Protocol):
    """Read-only GitHub source for deployment and collaborator inventories."""

    def get_deployments(self, owner: str, repository: str) -> GitHubPayload:
        """Return all deployment records with response hashes."""

    def get_collaborators(self, owner: str, repository: str) -> GitHubPayload:
        """Return all collaborators and their effective repository permissions."""


def evaluate_operational_controls(
    *,
    source: RepositoryOperationsSource,
    owner: str,
    repository: str,
    gate_bypass: CICDControlResult,
    policy: OperationsPolicy | None = None,
) -> OperationsReport:
    """Evaluate existing bypass evidence plus deployment and collaborator inventories."""
    if not owner.strip() or not repository.strip():
        raise ValueError("owner and repository are required")
    if gate_bypass.control_id != "CTRL-CUSTOM-016":
        raise ValueError("gate_bypass must be the CTRL-CUSTOM-016 result")
    selected_policy = policy or OperationsPolicy()
    policy_evidence = _policy_reference(selected_policy)

    deployment_result = _evaluate_deployments(
        source,
        owner,
        repository,
        selected_policy,
        policy_evidence,
    )
    permission_result = _evaluate_permissions(
        source,
        owner,
        repository,
        selected_policy,
        policy_evidence,
    )
    bypass_result = AuditControlResult(
        control_id="CTRL-CUSTOM-016",
        title=gate_bypass.title,
        status=gate_bypass.status,
        details=gate_bypass.details,
        evidence=tuple(_from_cicd_evidence(item) for item in gate_bypass.evidence),
    )
    controls = (bypass_result, deployment_result, permission_result)
    return OperationsReport(
        status="pass" if all(item.status == "pass" for item in controls) else "fail",
        controls=controls,
    )


def _evaluate_deployments(
    source: RepositoryOperationsSource,
    owner: str,
    repository: str,
    policy: OperationsPolicy,
    policy_evidence: OperationsEvidence,
) -> AuditControlResult:
    try:
        payload = source.get_deployments(owner, repository)
    except GitHubAPIError as error:
        return AuditControlResult(
            control_id="CTRL-CUSTOM-031",
            title="Detect manual production deployments",
            status="unavailable",
            details=(f"deployment inventory unavailable: {error}",),
            evidence=(policy_evidence, _from_github_evidence(error.evidence)),
        )
    if not isinstance(payload.data, list):
        raise ValueError("GitHub deployments endpoint must return a JSON list")
    deployments = tuple(GitHubDeployment.model_validate(item) for item in payload.data)
    production_names = {item.casefold() for item in policy.protected_environments}
    manual = tuple(
        item
        for item in deployments
        if item.environment.casefold() in production_names and _deployment_origin(item) == "manual"
    )
    unknown = tuple(
        item
        for item in deployments
        if item.environment.casefold() in production_names and _deployment_origin(item) == "unknown"
    )
    details: list[str] = []
    status: Literal["pass", "fail", "unavailable"] = "pass"
    if manual:
        status = "fail"
        details.extend(
            f"manual deployment {item.id} to {item.environment} by "
            f"{item.creator.login} at {item.created_at.isoformat()}"
            for item in manual
        )
    if unknown:
        status = "unavailable" if not manual else "fail"
        details.extend(
            f"deployment {item.id} to {item.environment} has unverified execution origin"
            for item in unknown
        )
    if not details:
        details.append("no manual deployments to configured protected environments were found")
    evidence = (
        policy_evidence,
        *(_from_github_evidence(item) for item in payload.evidence),
    )
    return AuditControlResult(
        control_id="CTRL-CUSTOM-031",
        title="Detect manual production deployments",
        status=status,
        details=tuple(details),
        evidence=evidence,
    )


def _evaluate_permissions(
    source: RepositoryOperationsSource,
    owner: str,
    repository: str,
    policy: OperationsPolicy,
    policy_evidence: OperationsEvidence,
) -> AuditControlResult:
    try:
        payload = source.get_collaborators(owner, repository)
    except GitHubAPIError as error:
        return AuditControlResult(
            control_id="CTRL-CUSTOM-032",
            title="Detect excessive repository permissions",
            status="unavailable",
            details=(f"collaborator inventory unavailable: {error}",),
            evidence=(policy_evidence, _from_github_evidence(error.evidence)),
        )
    if not isinstance(payload.data, list):
        raise ValueError("GitHub collaborators endpoint must return a JSON list")
    collaborators = tuple(GitHubCollaborator.model_validate(item) for item in payload.data)
    max_rank = _PERMISSION_RANK[policy.maximum_repository_permission]
    excessive = tuple(
        collaborator
        for collaborator in collaborators
        if _PERMISSION_RANK[collaborator.permissions.highest_role] > max_rank
    )
    details = (
        tuple(
            f"GitHub user ID {collaborator.id} has unapproved "
            f"{collaborator.permissions.highest_role} access"
            for collaborator in excessive
        )
        if excessive
        else ("all collaborator roles are within the configured maximum",)
    )
    evidence = (
        policy_evidence,
        *(_from_github_evidence(item) for item in payload.evidence),
    )
    return AuditControlResult(
        control_id="CTRL-CUSTOM-032",
        title="Detect excessive repository permissions",
        status="fail" if excessive else "pass",
        details=details,
        evidence=evidence,
    )


def _deployment_origin(deployment: GitHubDeployment) -> Literal["automated", "manual", "unknown"]:
    app = deployment.performed_via_github_app
    if app is not None and app.slug.casefold() in ("github-actions", "github-actions[bot]"):
        return "automated"
    if app is None and deployment.creator.type.casefold() == "user":
        return "manual"
    return "unknown"


def _policy_reference(policy: OperationsPolicy) -> OperationsEvidence:
    content_hash = hashlib.sha256(rfc8785.dumps(policy.model_dump(mode="json"))).hexdigest()
    return OperationsEvidence(
        source_system="policy",
        locator="operations-policy",
        content_hash=f"sha256:{content_hash}",
    )


def _from_github_evidence(evidence: GitHubEvidence) -> OperationsEvidence:
    return OperationsEvidence(
        source_system="github_api",
        locator=evidence.endpoint,
        content_hash=evidence.content_hash,
    )


def _from_cicd_evidence(evidence: CICDEvidence) -> OperationsEvidence:
    return OperationsEvidence(
        source_system=evidence.source_system,
        locator=evidence.locator,
        content_hash=evidence.content_hash,
    )
