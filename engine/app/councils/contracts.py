"""Structured contracts for reusable council interaction models. @req REQ-020"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

CouncilMode = Literal["base", "collaborative", "competitive", "hybrid"]
CouncilStopReason = Literal[
    "rule_resolved",
    "completed",
    "converged",
    "budget_exhausted",
    "round_ceiling",
]
DecisionBasis = Literal[
    "rule",
    "majority_vote",
    "tool_evidence",
    "challenger_review",
    "quality_bar",
    "human_review",
    "none",
]


class UntrustedDataBlock(BaseModel):
    """Repository or external content carried as quoted, untrusted data."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_ref: str = Field(min_length=1, max_length=2000)
    content: str


class ValidatedToolEvidence(BaseModel):
    """Trusted deterministic tool fact supplied separately from model output."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fact_key: str = Field(min_length=1, max_length=300)
    value: str = Field(min_length=1, max_length=4000)
    tool_name: str = Field(min_length=1, max_length=200)
    result_ref: str = Field(min_length=1, max_length=2000)
    verified: Literal[True] = True


class CouncilTask(BaseModel):
    """Validated task, trusted orchestration scope, and separately held data blocks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=4000)
    data_blocks: tuple[UntrustedDataBlock, ...] = Field(min_length=1)
    scope: str = Field(min_length=1, max_length=4000)
    question_type: Literal["factual", "judgment"] = "judgment"
    stop_condition: Literal["one_round", "no_new_challenges", "round_limit"] = "one_round"
    max_rounds: int = Field(default=3, ge=1, le=50)
    token_budget: int = Field(default=20_000, ge=1)
    quality_threshold: float = Field(default=0.8, ge=0, le=1)
    tool_evidence: tuple[ValidatedToolEvidence, ...] = ()
    tool_versions: dict[str, str] = Field(
        default_factory=lambda: {"council-engine": "0.1.0"},
        min_length=1,
    )

    @field_validator("tool_versions")
    @classmethod
    def validate_tool_versions(cls, value: dict[str, str]) -> dict[str, str]:
        """Require explicit names and versions for tools used by the task."""
        if any(not name.strip() or not version.strip() for name, version in value.items()):
            raise ValueError("tool names and versions must be non-empty")
        return value


class EvidenceCitation(BaseModel):
    """Evidence reference attached to an emitted finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    reference: str = Field(min_length=1, max_length=2000)
    kind: Literal["file", "requirement", "design", "tool", "evidence"] = "evidence"


class CitedStatement(BaseModel):
    """A claim that must carry evidence before it can be recorded as a finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    statement: str = Field(min_length=1, max_length=4000)
    citations: tuple[EvidenceCitation, ...] = Field(min_length=1)


class SecurityEvidence(BaseModel):
    """Deterministic scanner evidence supplied to the security council."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    severity: Literal["critical", "high", "medium", "low", "info"]
    file: str | None = Field(default=None, min_length=1, max_length=1000)
    line: int | None = Field(default=None, ge=1)
    requirement_id: str | None = Field(
        default=None,
        pattern=r"^REQ-[0-9]{3}$",
    )
    evidence_ref: str = Field(min_length=1, max_length=2000)
    summary: str = Field(min_length=1, max_length=1000)
    tools: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def require_traceable_location(self) -> SecurityEvidence:
        """Require one complete file location or a requirement ID."""
        file_location = self.file is not None and self.line is not None
        if (self.file is None) != (self.line is None):
            raise ValueError("security evidence file locations require both file and line")
        if file_location == (self.requirement_id is not None):
            raise ValueError("security evidence requires file/line or a requirement ID")
        return self


class SecurityFinding(BaseModel):
    """Catalog- and evidence-bound security finding proposed by a council worker."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    severity: Literal["critical", "high", "medium", "low", "info"]
    file: str | None = Field(default=None, min_length=1, max_length=1000)
    line: int | None = Field(default=None, ge=1)
    requirement_id: str | None = Field(default=None, pattern=r"^REQ-[0-9]{3}$")
    evidence_ref: str = Field(min_length=1, max_length=2000)
    explanation: str = Field(min_length=1, max_length=4000)
    suggested_fix: str = Field(min_length=1, max_length=4000)
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)

    @model_validator(mode="after")
    def require_traceable_location(self) -> SecurityFinding:
        """Require one complete file location or a requirement ID."""
        file_location = self.file is not None and self.line is not None
        if (self.file is None) != (self.line is None):
            raise ValueError("security finding file locations require both file and line")
        if file_location == (self.requirement_id is not None):
            raise ValueError("security finding requires file/line or a requirement ID")
        return self


class TradeOff(BaseModel):
    """A candidate option and its explicitly reported costs and benefits."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    option: str = Field(min_length=1, max_length=1000)
    benefit: str = Field(min_length=1, max_length=2000)
    cost: str = Field(min_length=1, max_length=2000)


class RejectedAlternative(BaseModel):
    """A rejected option retained together with its rationale and origin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    option: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=2000)
    proposed_by: str = Field(min_length=1, max_length=200)


class Critique(BaseModel):
    """One agent's structured critique of another agent's contribution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    target_agent_id: str = Field(min_length=1, max_length=200)
    strengths: tuple[str, ...] = ()
    shortcomings: tuple[str, ...] = ()
    tradeoffs: tuple[TradeOff, ...] = ()


class AgentOutput(BaseModel):
    """Only accepted worker response shape for all council strategies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=4000)
    recommendation: str | None = Field(default=None, max_length=2000)
    findings: tuple[CitedStatement, ...] = ()
    security_findings: tuple[SecurityFinding, ...] = ()
    counter_findings: tuple[CitedStatement, ...] = ()
    unplanned_edge_case: CitedStatement | None = None
    tradeoffs: tuple[TradeOff, ...] = ()
    rejected_alternatives: tuple[RejectedAlternative, ...] = ()
    critiques: tuple[Critique, ...] = ()
    shortcomings: tuple[str, ...] = ()
    patch_requests: tuple[str, ...] = ()
    quality_score: float = Field(default=0, ge=0, le=1)
    token_usage: int = Field(default=0, ge=0)


class AgentPrompt(BaseModel):
    """Structured model request with instructions and untrusted data kept separate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str
    model: str
    phase: str
    remaining_token_budget: int = Field(ge=0)
    instructions: str
    objective: str
    scope: str
    stop_condition: str
    data_block: str
    context_block: str
    enable_thinking: bool | None = None


class RuleDecision(BaseModel):
    """A deterministic rule result that avoids an unnecessary LLM call."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: AgentOutput
    rationale: str = Field(min_length=1, max_length=4000)


class HumanOpenItem(BaseModel):
    """Unresolved council work that must be reviewed by a human."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str = Field(min_length=1, max_length=1000)
    reason: str = Field(min_length=1, max_length=2000)
    routed_to: Literal["human"] = "human"


class CouncilOutcome(BaseModel):
    """Advisory, schema-validated result shared by all interaction strategies."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    council_id: str
    mode: CouncilMode
    authority: Literal["advisory"] = "advisory"
    decision: str | None = None
    decision_basis: DecisionBasis = "none"
    decision_evidence: tuple[str, ...] = ()
    outputs: tuple[AgentOutput, ...] = ()
    findings: tuple[CitedStatement, ...] = ()
    counter_findings: tuple[CitedStatement, ...] = ()
    tradeoffs: tuple[TradeOff, ...] = ()
    rejected_alternatives: tuple[RejectedAlternative, ...] = ()
    critiques: tuple[Critique, ...] = ()
    votes: dict[str, int] = Field(default_factory=dict)
    dissenting_agents: tuple[str, ...] = ()
    rounds_completed: int = Field(default=0, ge=0)
    token_usage: int = Field(default=0, ge=0)
    stop_reason: CouncilStopReason
    human_open_items: tuple[HumanOpenItem, ...] = ()
    human_review_required: bool = False


class CouncilSessionEvent(BaseModel):
    """Local auditable record of one agent action or final council decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: Literal["agent_response", "council_decision"]
    council_id: str
    task_id: str
    agent_id: str | None = None
    phase: str | None = None
    model_version: str = Field(min_length=1, max_length=300)
    prompt_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    input_hashes: dict[str, str] = Field(min_length=1)
    tool_versions: dict[str, str] = Field(min_length=1)
    response: AgentOutput | None = None
    outcome: CouncilOutcome | None = None
    reasoning: str = Field(min_length=1, max_length=4000)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
