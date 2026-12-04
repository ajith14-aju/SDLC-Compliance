"""Validated orchestration events, council reports, and run results. @req REQ-018"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EventType = Literal[
    "commit",
    "pull_request",
    "tag",
    "pipeline_run",
    "requirement_changed",
    "design_changed",
    "manual_request",
]
Severity = Literal["info", "low", "medium", "high", "critical"]
StopReason = Literal[
    "converged",
    "token_budget",
    "time_budget",
    "round_limit",
    "hard_ceiling",
]
CitationKind = Literal["file_line", "requirement", "design", "evidence", "tool_output"]


class Event(BaseModel):
    """Validated request sent to the orchestration layer."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1, max_length=200)
    event_type: EventType
    repository: str = Field(min_length=1, max_length=500)
    branch: str = Field(min_length=1, max_length=500)
    target_branch: str | None = Field(default=None, max_length=500)
    commit_sha: str | None = Field(default=None, pattern=r"^(?i:[a-f0-9]{40}|[a-f0-9]{64})$")
    pull_request_number: int | None = Field(default=None, gt=0)
    pipeline_run_id: int | None = Field(default=None, gt=0)
    release_candidate: bool = False
    audit: bool = False
    severity_hint: Severity | None = None

    @property
    def idempotency_key(self) -> str:
        """Return the stable Request ID used to deduplicate jobs."""
        return self.request_id


class EvidenceCitation(BaseModel):
    """A verifiable citation supporting a council finding."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    kind: CitationKind
    reference: str = Field(min_length=1, max_length=2000)
    file: str | None = Field(default=None, max_length=1000)
    line: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def validate_file_line(self) -> EvidenceCitation:
        """Require both location fields for file-line citations."""
        if self.kind == "file_line" and (not self.file or self.line is None):
            raise ValueError("file_line citations require a file and positive line")
        return self


class CouncilFinding(BaseModel):
    """Finding contract accepted from a specialist council."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    severity: Severity
    file: str | None = Field(default=None, min_length=1, max_length=1000)
    line: int | None = Field(default=None, ge=1)
    requirement_id: str | None = Field(default=None, pattern=r"^REQ-[0-9]{3}$")
    evidence_ref: str = Field(min_length=1, max_length=2000)
    explanation: str = Field(min_length=1, max_length=4000)
    suggested_fix: str = Field(min_length=1, max_length=4000)
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    citations: tuple[EvidenceCitation, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def require_traceable_location_and_evidence(self) -> CouncilFinding:
        """Require one location form and a citation that matches the evidence ref."""
        file_location = self.file is not None and self.line is not None
        if (self.file is None) != (self.line is None):
            raise ValueError("finding file locations require both file and line")
        if file_location == (self.requirement_id is not None):
            raise ValueError("finding requires file/line or a requirement ID")
        if not any(
            citation.kind == "evidence" and citation.reference == self.evidence_ref
            for citation in self.citations
        ):
            raise ValueError("finding evidence_ref must be present in its evidence citations")
        return self


class HumanOpenItem(BaseModel):
    """Unresolved work explicitly routed to a human reviewer."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=2000)
    citations: tuple[EvidenceCitation, ...] = ()
    routed_to: Literal["human"] = "human"


class EdgeCase(BaseModel):
    """Council-reported case that falls outside deterministic rules."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: str = Field(min_length=1, max_length=2000)
    citations: tuple[EvidenceCitation, ...] = Field(min_length=1)


class CouncilReport(BaseModel):
    """Schema-validated report submitted by a council for each round."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    findings: tuple[CouncilFinding, ...] = ()
    open_items: tuple[HumanOpenItem, ...] = ()
    token_usage: int = Field(default=0, ge=0)
    edge_case: EdgeCase | None = None


class CouncilRunContext(BaseModel):
    """Bounded, read-only inputs supplied to one stateless council invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: Event
    round_number: int = Field(ge=1)
    prior_findings: tuple[CouncilFinding, ...]
    remaining_tokens: int = Field(ge=0)
    deadline: datetime

    @field_validator("deadline")
    @classmethod
    def require_aware_deadline(cls, value: datetime) -> datetime:
        """Reject a deadline without timezone information."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("council deadline must be timezone-aware")
        return value


class EscalationRecord(BaseModel):
    """Auditable one-shot deep-reasoning guidance record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    council_id: str
    reason: str
    guidance: str = Field(min_length=1, max_length=10000)
    created_at: datetime
    citations: tuple[EvidenceCitation, ...] = Field(min_length=1)

    @field_validator("created_at")
    @classmethod
    def require_aware_timestamp(cls, value: datetime) -> datetime:
        """Reject an escalation timestamp without timezone information."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("escalation timestamp must be timezone-aware")
        return value


class OrchestrationResult(BaseModel):
    """Validated final or partial result from the orchestration agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    route_rule: str
    tier: Literal["fast", "full"]
    stages: tuple[str, ...]
    rounds_completed: int = Field(ge=0)
    max_rounds: int = Field(ge=1)
    stop_reason: StopReason
    partial: bool
    human_review_required: bool
    findings: tuple[CouncilFinding, ...]
    open_items: tuple[HumanOpenItem, ...]
    escalations: tuple[EscalationRecord, ...]
    tokens_used: int = Field(ge=0)
    elapsed_seconds: float = Field(ge=0)

    @model_validator(mode="after")
    def validate_stop_consistency(self) -> OrchestrationResult:
        """Ensure partial and critical outcomes always carry human review work."""
        expected_partial = self.stop_reason != "converged"
        if self.partial != expected_partial:
            raise ValueError("partial must match whether the run stopped before convergence")
        if self.rounds_completed > self.max_rounds:
            raise ValueError("completed rounds cannot exceed the configured maximum")
        if self.partial and not self.open_items:
            raise ValueError("partial results require at least one human-routed open item")
        contains_critical = any(finding.severity == "critical" for finding in self.findings)
        if contains_critical and not self.human_review_required:
            raise ValueError("critical findings require human review")
        if contains_critical and not self.open_items:
            raise ValueError("critical findings require a human-routed open item")
        if self.open_items and not self.human_review_required:
            raise ValueError("open items require human review")
        return self


def validate_council_report(report: CouncilReport | dict[str, object]) -> CouncilReport:
    """Validate council schema and enforce evidence citation for every finding."""
    validated = CouncilReport.model_validate(report)
    for finding in validated.findings:
        if not finding.citations:
            raise ValueError(f"finding {finding.finding_id} has no evidence citations")
    return validated
