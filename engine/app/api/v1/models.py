"""Pydantic v2 request and response contracts for the /v1 IDE API. @req REQ-014 @req REQ-017"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from app.egress.classify import DataClassification, RepositoryLabel
from app.egress.gate import EgressAuditEntry, EgressConsumer, EgressPolicy
from app.identity.principals import PrincipalType, Role
from app.policy.models import ExceptionStatus

ApiRunMode = Literal["local", "ci", "server", "model_b"]
ApiAuthority = Literal["advisory", "authoritative"]
GateDecisionState = Literal["Block", "Warn", "Info"]
DiagnosticSeverity = Literal["error", "warning", "information", "hint"]
FindingStatus = Literal["open", "fixed", "false_positive", "accepted_risk", "waived"]
FeedbackKind = Literal["false_positive", "accepted_risk"]
GoNoGoDecision = Literal["go", "no_go", "conditional"]
AnalysisJobStatus = Literal["queued", "running", "completed", "failed"]


class PageMeta(BaseModel):
    """Offset-based pagination metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    total: int = Field(ge=0)
    has_more: bool
    next_offset: int | None = None


class DiagnosticPosition(BaseModel):
    """Zero-based line and character position matching LSP/VS Code diagnostics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    line: int = Field(ge=0)
    character: int = Field(ge=0)


class DiagnosticRange(BaseModel):
    """Zero-based start/end range matching LSP/VS Code diagnostics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    start: DiagnosticPosition
    end: DiagnosticPosition


class DiagnosticFinding(BaseModel):
    """Diagnostics-shaped governance finding with mandatory evidence reference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    rule_id: str = Field(min_length=1, max_length=200)
    stage: str = Field(min_length=1, max_length=100)
    severity: DiagnosticSeverity
    gate_action: GateDecisionState
    status: FindingStatus = "open"
    message: str = Field(min_length=1, max_length=2000)
    file: str | None = None
    range: DiagnosticRange | None = None
    evidence_ref: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    fingerprint: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    tool: str = Field(min_length=1, max_length=100)
    requirement_id: str | None = Field(default=None, pattern=r"^REQ-[0-9]{3}$")
    remediation_hint: str | None = Field(default=None, max_length=1000)


class FileAnalysisRequest(BaseModel):
    """Single-file or diff payload submitted by the IDE for fast deterministic checks."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        json_schema_extra={
            "anyOf": [
                {"required": ["content"], "properties": {"content": {"type": "string"}}},
                {"required": ["diff"], "properties": {"diff": {"type": "string"}}},
            ]
        },
    )
    file_path: str = Field(min_length=1, max_length=1000)
    content: str | None = Field(default=None, max_length=2_000_000)
    diff: str | None = Field(default=None, max_length=2_000_000)
    language_id: str | None = Field(default=None, max_length=100)
    base_ref: str = Field(default="HEAD", min_length=1, max_length=200)
    head_ref: str = Field(default="HEAD", min_length=1, max_length=200)

    @model_validator(mode="after")
    def require_content_or_diff(self) -> FileAnalysisRequest:
        if self.content is None and self.diff is None:
            raise ValueError("either content or diff must be provided")
        return self


class FileAnalysisResponse(BaseModel):
    """Diagnostics-shaped findings for a single file or diff."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    mode: ApiRunMode
    authority: ApiAuthority
    file_path: str
    findings: tuple[DiagnosticFinding, ...]
    diagnostics_count: int = Field(ge=0)
    evaluated_at: datetime


class WorkspaceAnalysisRequest(BaseModel):
    """Async workspace council analysis request."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    ref: str = Field(default="HEAD", min_length=1, max_length=200, pattern=r".*\S.*")
    councils: tuple[str, ...] = ()
    include_paths: tuple[str, ...] = ()


class WorkspaceAnalysisJobResponse(BaseModel):
    """Created async workspace analysis job with SSE event stream location."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: str
    status: AnalysisJobStatus
    mode: ApiRunMode
    authority: ApiAuthority
    ref: str
    councils: tuple[str, ...]
    events_url: str
    findings: tuple[DiagnosticFinding, ...] = ()
    created_at: datetime


class CouncilProgressEvent(BaseModel):
    """Structured Server-Sent Event payload for workspace council progress."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: Literal["job.started", "council.progress", "council.finding", "job.completed"]
    job_id: str
    mode: ApiRunMode
    authority: ApiAuthority
    council: str | None = None
    stage: str | None = None
    progress_pct: int = Field(ge=0, le=100)
    message: str
    finding: DiagnosticFinding | None = None
    timestamp: datetime


class GateControlStatus(BaseModel):
    """Per-control gate status summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    title: str
    action: GateDecisionState
    passed: bool
    evidence_refs: tuple[str, ...]


class GateStatusResponse(BaseModel):
    """Current Block/Warn/Info state for a branch, PR, or release ref."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ref: str
    mode: ApiRunMode
    authority: ApiAuthority
    decision: GateDecisionState
    controls: tuple[GateControlStatus, ...]
    findings: tuple[DiagnosticFinding, ...]
    evaluated_at: datetime


class RequirementSummary(BaseModel):
    """Summary of a tracked requirement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    title: str
    status: str
    source_path: str
    linked_controls: tuple[str, ...] = ()


class RequirementDetail(BaseModel):
    """Full requirement specification and metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    title: str
    status: str
    source_path: str
    body: str
    linked_controls: tuple[str, ...] = ()
    acceptance_criteria: tuple[str, ...] = ()


class RequirementListResponse(BaseModel):
    """Paginated list of requirements."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[RequirementSummary, ...]
    page: PageMeta


class RequirementAnalyzeRequest(BaseModel):
    """Optional override text when analyzing a requirement."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    requirement_text: str | None = Field(default=None, min_length=1, max_length=100_000)


class RequirementAnalyzeResponse(BaseModel):
    """Deterministic + advisory analysis findings for one requirement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requirement_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    mode: ApiRunMode
    authority: ApiAuthority
    quality_score: int = Field(ge=0, le=100)
    findings: tuple[DiagnosticFinding, ...]
    analyzed_at: datetime


class TraceabilityNode(BaseModel):
    """Single node in a requirement's forward or backward traceability chain."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["requirement", "design", "code", "test", "control", "finding", "policy"]
    id: str
    title: str
    locator: str | None = None


class TraceabilityChainResponse(BaseModel):
    """Forward and backward traceability graph for a requirement."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    req_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    title: str
    backward: tuple[TraceabilityNode, ...]
    forward: tuple[TraceabilityNode, ...]
    coverage_complete: bool


class FindingsListResponse(BaseModel):
    """Paginated findings response with mandatory mode and authority."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: ApiRunMode
    authority: ApiAuthority
    items: tuple[DiagnosticFinding, ...]
    page: PageMeta


class FindingFeedbackRequest(BaseModel):
    """Human feedback marking a finding as false positive or accepted risk."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    feedback: FeedbackKind
    reason: str = Field(min_length=1, max_length=4000, pattern=r".*\S.*")


class FindingFeedbackResponse(BaseModel):
    """Recorded finding feedback and updated precision metrics."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    feedback: FeedbackKind
    reason: str
    recorded_by: str
    recorded_at: datetime
    false_positive_rate_by_control: dict[str, float]


class ExceptionCreateRequest(BaseModel):
    """Request a time-bounded policy exception."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        json_schema_extra={
            "anyOf": [
                {
                    "required": ["control_id"],
                    "properties": {"control_id": {"type": "string"}},
                },
                {
                    "required": ["finding_id"],
                    "properties": {"finding_id": {"type": "string"}},
                },
            ]
        },
    )

    control_id: str | None = Field(default=None, pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    finding_id: str | None = Field(default=None, min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=4000, pattern=r".*\S.*")
    expires_at: datetime

    @field_validator("expires_at", mode="before")
    @classmethod
    def require_string_datetime(cls, value: object) -> object:
        if not isinstance(value, (str, datetime)):
            raise ValueError("expires_at must be an ISO-8601 datetime string")
        return value

    @model_validator(mode="after")
    def require_target_and_tz(self) -> ExceptionCreateRequest:
        if self.control_id is None and self.finding_id is None:
            raise ValueError("either control_id or finding_id must be provided")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("expires_at must include a timezone")
        return self


class ExceptionApproveRequest(BaseModel):
    """Optional approval note when approving an exception."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    note: str | None = Field(default=None, max_length=2000)


class ExceptionItem(BaseModel):
    """Exception record exposed by /v1/exceptions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    control_id: str | None = None
    finding_id: str | None = None
    requested_by: str
    approver_id: str | None = None
    reason: str
    expires_at: datetime
    status: ExceptionStatus
    evidence_ref: str
    effective: bool


class ExceptionListResponse(BaseModel):
    """Paginated exceptions list."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[ExceptionItem, ...]
    page: PageMeta


class GoNoGoReportResponse(BaseModel):
    """Evidence-backed Go/No-Go release readiness report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    release: str
    mode: ApiRunMode
    authority: ApiAuthority
    decision: GoNoGoDecision
    summary: str
    controls: tuple[GateControlStatus, ...]
    findings: tuple[DiagnosticFinding, ...]
    exceptions: tuple[ExceptionItem, ...]
    generated_at: datetime
    signature: str | None = None


class EvidenceBundleCreateRequest(BaseModel):
    """Request to assemble and sign a Requirement-to-Release evidence bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    engagement_id: str = Field(min_length=1, max_length=200)
    release: str | None = Field(default=None, min_length=1, max_length=200)


class EvidenceBundleCreateResponse(BaseModel):
    """Signed evidence bundle receipt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bundle_id: str
    engagement_id: str
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature: str
    stage_count: int = Field(ge=1)
    created_at: datetime


class AuditStageRecord(BaseModel):
    """Per-stage compliance summary captured in a signed evidence bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stage: str
    status: Literal["pass", "warn", "block", "info"]
    findings_count: int = Field(ge=0)
    summary: str


class AuditBlackboardEntry(BaseModel):
    """Immutable council or scanner log entry recorded on the governance blackboard."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    entry_id: str
    stage: str
    source: str
    summary: str
    timestamp: datetime


class AuditEgressEvent(BaseModel):
    """Privacy egress gate decision recorded for independent audit verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    consumer: str
    allowed: bool
    reason_code: str
    timestamp: datetime


class EvidenceBundleReportResponse(BaseModel):
    """Read-only, cryptographically signed audit report for independent verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bundle_id: str
    engagement_id: str
    release: str | None = None
    mode: ApiRunMode
    authority: ApiAuthority
    decision: GoNoGoDecision
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature: str
    public_key_b64: str
    canonical_json: str
    stages: tuple[AuditStageRecord, ...]
    findings: tuple[DiagnosticFinding, ...]
    exceptions: tuple[ExceptionItem, ...]
    blackboard_log: tuple[AuditBlackboardEntry, ...]
    egress_audit_log: tuple[AuditEgressEvent, ...]
    created_at: datetime


class EvidenceBundleVerifyResponse(BaseModel):
    """Cryptographic and stage-completeness verification result for an evidence bundle."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bundle_id: str
    valid: bool
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    verified_stages: tuple[str, ...]
    errors: tuple[str, ...] = ()
    verified_at: datetime


class PrincipalProfileResponse(BaseModel):
    """Authenticated caller identity, roles, and effective permissions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_id: str
    principal_type: PrincipalType
    workspace_id: str
    roles: tuple[Role, ...]
    permissions: tuple[str, ...]
    auth_method: Literal["token", "mtls"]


class RoleDefinition(BaseModel):
    """Governance role and its granted permissions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Role
    permissions: tuple[str, ...]


class RolesListResponse(BaseModel):
    """All governance roles defined by the engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    roles: tuple[RoleDefinition, ...]


class NotificationItem(BaseModel):
    """Governance notification item for the IDE user."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    category: str
    severity: Literal["info", "warn", "critical"]
    title: str
    message: str
    acknowledged: bool
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    created_at: datetime


class NotificationsListResponse(BaseModel):
    """Paginated notifications list."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: tuple[NotificationItem, ...]
    page: PageMeta


class NotificationAckResponse(BaseModel):
    """Result of acknowledging a notification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    notification_id: str
    acknowledged: bool
    acknowledged_by: str
    acknowledged_at: datetime


class EgressPolicyResponse(BaseModel):
    """Read-only view of the effective egress policy and recent audit events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy: EgressPolicy
    recent_events: tuple[EgressAuditEntry, ...]
    total_events: int = Field(ge=0)
    read_only: Literal[True] = True


class EgressPrepareRequest(BaseModel):
    """IDE request to evaluate classification, projection, and redaction on the engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str | None = Field(default=None, min_length=1, max_length=200)
    consumer: EgressConsumer
    repository_label: RepositoryLabel = "unsure"
    paths: tuple[str, ...] = ()
    payload: dict[str, object]
    snippet: str | None = Field(default=None, max_length=100_000)
    workspace_snippets_opt_in: StrictBool = False
    zero_retention_terms_verified: StrictBool = False


class EgressPrepareResponse(BaseModel):
    """Engine-approved egress projection and redaction decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    allowed: bool
    consumer: EgressConsumer
    classification: DataClassification
    payload: dict[str, Any] | list[Any] | str | int | float | bool | None = None
    output_bytes: int = Field(ge=0)
    redaction_count: int = Field(ge=0)
    reason_code: str


class HealthResponse(BaseModel):
    """Process liveness and API version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["ok"]
    version: str
    timestamp: datetime


class CapabilitiesResponse(BaseModel):
    """Runtime capabilities advertised to the IDE client."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: ApiRunMode
    authority: ApiAuthority
    available_councils: tuple[str, ...]
    catalog_version: str
    api_version: str = "v1"
    features: tuple[str, ...] = (
        "sse_workspace_analysis",
        "problem_json",
        "idempotency_request_id",
        "rate_limiting",
        "pagination",
    )


class CustomComplianceRuleInput(BaseModel):
    """Custom project-level compliance rule definition."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    workspace_root: str | None = Field(default=None, max_length=500)
    rule_id: str | None = Field(default=None, max_length=64)
    title: str = Field(min_length=2, max_length=160)
    pattern: str = Field(min_length=1, max_length=300)
    severity: Literal["error", "warning", "information", "hint"] = "warning"
    gate_action: Literal["Block", "Warn", "Info"] = "Warn"
    stage: str = Field(default="security", min_length=2, max_length=64)
    message: str = Field(min_length=2, max_length=400)


class ProjectInitRequest(BaseModel):
    """Request to scaffold the 3 SDLC governance docs and optional custom rule."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    workspace_root: str | None = Field(default=None, max_length=500)
    project_name: str = Field(default="New Project", min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=4000)
    custom_rule: CustomComplianceRuleInput | None = None


class ProjectInitResponse(BaseModel):
    """Result of scaffolding project governance files."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    created_files: tuple[str, ...]
    custom_rules_count: int = Field(ge=0)
    message: str


class AddCustomRuleResponse(BaseModel):
    """Result of adding a custom rule and validating the codebase against it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    title: str
    files_scanned: int = Field(ge=0)
    findings: tuple[DiagnosticFinding, ...]


class ProjectRequirementsValidateRequest(BaseModel):
    """Request to validate Description -> OBJ -> REQ alignment and drift."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    workspace_root: str | None = Field(default=None, max_length=500)
    explain_target: str | None = Field(default=None, max_length=160)


class ProjectRequirementsValidateResponse(BaseModel):
    """Validation result for project objectives, requirements, drift, and design coverage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: ApiRunMode
    authority: ApiAuthority
    objectives_count: int = Field(ge=0)
    requirements_count: int = Field(ge=0)
    added_requirements: tuple[str, ...]
    removed_requirements: tuple[str, ...]
    unaddressed_in_design: tuple[str, ...]
    stale_in_design: tuple[str, ...]
    findings: tuple[DiagnosticFinding, ...]
    explanation: str | None = None
