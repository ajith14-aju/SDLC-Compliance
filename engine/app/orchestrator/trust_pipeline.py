"""Five-stage evidence and human-trust pipeline for findings. @req REQ-030"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.llm.judge import IndependentJudge, JudgeInput, JudgeResult
from app.orchestrator.trust_feedback import TrustFeedbackStore

FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
ReviewedSeverity = Literal["critical", "high", "medium", "low", "info", "needs review"]
EvidenceKind = Literal["file_line", "tool_output", "requirement"]
PipelineStage = Literal[
    "deterministic_tools",
    "council_reasoning",
    "evidence_check",
    "independent_judge",
    "human_decision",
]
TrustRunMode = Literal["local", "ci", "server"]
TrustAuthority = Literal["advisory", "authoritative"]

PIPELINE_STAGES: tuple[PipelineStage, ...] = (
    "deterministic_tools",
    "council_reasoning",
    "evidence_check",
    "independent_judge",
    "human_decision",
)


class TrustFindingCandidate(BaseModel):
    """Untrusted deterministic-tool or council claim awaiting evidence verification."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    claim: str = Field(min_length=1, max_length=4000)
    severity: FindingSeverity
    producer_model_id: str = Field(min_length=1, max_length=500)
    file: str | None = Field(default=None, max_length=1000)
    line: int | None = None
    snapshot_ref: str | None = Field(default=None, max_length=300)
    tool_output_ref: str | None = Field(default=None, max_length=2000)
    requirement_id: str | None = Field(default=None, pattern=r"^REQ-[0-9]{3}$")


class TrustRunContext(BaseModel):
    """Immutable repository snapshot and evidence indexes for one trust-pipeline run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1, max_length=200)
    workspace_id: str = Field(min_length=1, max_length=200)
    mode: TrustRunMode = "local"
    snapshot_ref: str = Field(min_length=1, max_length=300)
    repository_label: Literal["public", "internal", "sensitive", "unsure"] = "unsure"
    snapshot: Mapping[str, str]
    tool_outputs: Mapping[str, str]
    requirements: Mapping[str, str]


class EvidenceSnippet(BaseModel):
    """Small source excerpt resolved from the run's trusted evidence index."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: EvidenceKind
    reference: str = Field(min_length=1, max_length=2000)
    text: str = Field(min_length=1, max_length=4000)


class EvidenceCheckedFinding(BaseModel):
    """Candidate paired with source text fetched by the deterministic evidence checker."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate: TrustFindingCandidate
    evidence: tuple[EvidenceSnippet, ...] = Field(min_length=1)


class DroppedFinding(BaseModel):
    """Content-free reason a candidate was excluded before judging."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    reason_code: str


class EvidenceCheckResult(BaseModel):
    """Accepted evidence-bound candidates and rejected candidates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted: tuple[EvidenceCheckedFinding, ...]
    dropped: tuple[DroppedFinding, ...]


class TrustReviewedFinding(BaseModel):
    """Evidence-backed finding and independent judge outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    candidate: TrustFindingCandidate
    evidence: tuple[EvidenceSnippet, ...]
    original_severity: FindingSeverity
    severity: ReviewedSeverity
    verdict: Literal["supported", "unsupported", "uncertain"]
    rationale: str
    human_review_required: bool


class HumanReviewItem(BaseModel):
    """Explicit pending human decision for a judge disagreement or uncertainty."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_id: str
    control_id: str
    reason: str
    status: Literal["pending"] = "pending"


class TrustPipelineMetrics(BaseModel):
    """Quality metrics for one run and workspace feedback history."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dropped_for_no_evidence: int = Field(ge=0)
    judge_disagreements: int = Field(ge=0)
    uncertain_judgments: int = Field(ge=0)
    false_positive_rate_by_control: dict[str, float]


class TrustPipelineResult(BaseModel):
    """Completed five-stage run; unresolved claims remain explicitly human-routed."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    mode: TrustRunMode
    authority: TrustAuthority
    stages_completed: tuple[PipelineStage, ...]
    findings: tuple[TrustReviewedFinding, ...]
    dropped: tuple[DroppedFinding, ...]
    human_review: tuple[HumanReviewItem, ...]
    metrics: TrustPipelineMetrics


class DeterministicToolStage(Protocol):
    """First stage; emits tool-backed candidate claims without LLM reasoning."""

    def run(self, context: TrustRunContext) -> Sequence[TrustFindingCandidate]:
        """Run deterministic tools against the pinned snapshot."""


class CouncilReasoningStage(Protocol):
    """Second stage; challenges deterministic output and may add evidence-backed claims."""

    @property
    def model_id(self) -> str:
        """Return the canonical producer model ID for council reasoning."""

    def reason(
        self,
        context: TrustRunContext,
        deterministic_findings: Sequence[TrustFindingCandidate],
    ) -> Sequence[TrustFindingCandidate]:
        """Produce candidate findings; their producer IDs must match this model."""


class EvidenceChecker:
    """Resolve citations against the run snapshot and drop unverifiable claims."""

    def check(
        self,
        candidates: Sequence[TrustFindingCandidate],
        context: TrustRunContext,
    ) -> EvidenceCheckResult:
        accepted: list[EvidenceCheckedFinding] = []
        dropped: list[DroppedFinding] = []
        for candidate in candidates:
            snippets, reason = self._resolve(candidate, context)
            if reason is not None:
                dropped.append(DroppedFinding(finding_id=candidate.finding_id, reason_code=reason))
            else:
                accepted.append(
                    EvidenceCheckedFinding(candidate=candidate, evidence=tuple(snippets))
                )
        return EvidenceCheckResult(accepted=tuple(accepted), dropped=tuple(dropped))

    @staticmethod
    def _resolve(
        candidate: TrustFindingCandidate,
        context: TrustRunContext,
    ) -> tuple[list[EvidenceSnippet], str | None]:
        has_file = candidate.file is not None
        has_line = candidate.line is not None
        if has_file != has_line:
            return [], "incomplete_file_line_reference"
        if (
            not (has_file and has_line)
            and not candidate.tool_output_ref
            and not candidate.requirement_id
        ):
            return [], "no_evidence_reference"

        snippets: list[EvidenceSnippet] = []
        if has_file and has_line:
            if candidate.snapshot_ref != context.snapshot_ref:
                return [], "snapshot_reference_mismatch"
            source = context.snapshot.get(candidate.file or "")
            if source is None:
                return [], "snapshot_file_missing"
            lines = source.splitlines()
            line_number = candidate.line
            if line_number is None or line_number < 1 or line_number > len(lines):
                return [], "line_not_in_snapshot"
            text = lines[line_number - 1].strip()
            if not text:
                return [], "evidence_empty"
            snippets.append(
                EvidenceSnippet(
                    kind="file_line",
                    reference=f"{candidate.file}:{line_number}@{context.snapshot_ref}",
                    text=text[:4000],
                )
            )
        if candidate.tool_output_ref:
            tool_text = context.tool_outputs.get(candidate.tool_output_ref)
            if tool_text is None:
                return [], "tool_output_missing"
            tool_text = tool_text.strip()
            if not tool_text:
                return [], "evidence_empty"
            if len(tool_text) > 4000:
                return [], "evidence_too_large"
            snippets.append(
                EvidenceSnippet(
                    kind="tool_output",
                    reference=candidate.tool_output_ref,
                    text=tool_text,
                )
            )
        if candidate.requirement_id:
            requirement_text = context.requirements.get(candidate.requirement_id)
            if requirement_text is None:
                return [], "requirement_missing"
            requirement_text = requirement_text.strip()
            if not requirement_text:
                return [], "evidence_empty"
            if len(requirement_text) > 4000:
                return [], "evidence_too_large"
            snippets.append(
                EvidenceSnippet(
                    kind="requirement",
                    reference=candidate.requirement_id,
                    text=requirement_text,
                )
            )
        if not snippets:
            return [], "no_evidence_reference"
        return snippets, None


class TrustPipeline:
    """Run deterministic, council, evidence, independent-judge, and human stages in order."""

    def __init__(
        self,
        deterministic_tools: DeterministicToolStage,
        council: CouncilReasoningStage,
        evidence_checker: EvidenceChecker,
        judge: IndependentJudge,
        feedback_store: TrustFeedbackStore,
    ) -> None:
        self._deterministic_tools = deterministic_tools
        self._council = council
        self._evidence_checker = evidence_checker
        self._judge = judge
        self._feedback_store = feedback_store

    def run(self, context: TrustRunContext) -> TrustPipelineResult:
        """Complete all five stages or raise; no invalid stage is returned as success."""
        deterministic_findings = tuple(self._deterministic_tools.run(context))
        council_findings = tuple(self._council.reason(context, deterministic_findings))
        for finding in council_findings:
            if finding.producer_model_id != self._council.model_id:
                raise ValueError("council finding producer model does not match council assignment")

        all_findings = deterministic_findings + council_findings
        seen_ids: set[str] = set()
        for finding in all_findings:
            if finding.finding_id in seen_ids:
                raise ValueError(f"duplicate finding ID in trust pipeline: {finding.finding_id}")
            seen_ids.add(finding.finding_id)

        evidence_result = self._evidence_checker.check(all_findings, context)
        reviewed: list[TrustReviewedFinding] = []
        human_review: list[HumanReviewItem] = []
        disagreements = 0
        uncertain = 0
        for item in evidence_result.accepted:
            candidate = item.candidate
            evidence_text = "\n\n".join(
                f"[{snippet.kind}: {snippet.reference}]\n{snippet.text}"
                for snippet in item.evidence
            )
            if len(evidence_text) > 12_000:
                dropped = DroppedFinding(
                    finding_id=candidate.finding_id,
                    reason_code="evidence_too_large",
                )
                evidence_result = evidence_result.model_copy(
                    update={"dropped": (*evidence_result.dropped, dropped)}
                )
                continue
            judge_input = JudgeInput(
                request_id=_judge_request_id(context.request_id, candidate.finding_id),
                finding_id=candidate.finding_id,
                claim=candidate.claim,
                evidence_snippet=evidence_text,
                repository_label=context.repository_label,
                paths=(candidate.file,) if candidate.file is not None else (),
            )
            judge_result: JudgeResult = self._judge.review(
                judge_input,
                producer_model_id=candidate.producer_model_id,
            )
            disagreed = judge_result.verdict == "unsupported"
            needs_human = judge_result.verdict != "supported"
            disagreements += int(disagreed)
            uncertain += int(judge_result.verdict == "uncertain")
            reviewed_finding = TrustReviewedFinding(
                candidate=candidate,
                evidence=item.evidence,
                original_severity=candidate.severity,
                severity="needs review" if needs_human else candidate.severity,
                verdict=judge_result.verdict,
                rationale=judge_result.rationale,
                human_review_required=needs_human,
            )
            reviewed.append(reviewed_finding)
            if needs_human:
                human_review.append(
                    HumanReviewItem(
                        finding_id=candidate.finding_id,
                        control_id=candidate.control_id,
                        reason=judge_result.rationale,
                    )
                )

        self._feedback_store.register_findings(
            context.workspace_id,
            tuple(
                (finding.candidate.finding_id, finding.candidate.control_id) for finding in reviewed
            ),
        )
        metrics = TrustPipelineMetrics(
            dropped_for_no_evidence=len(evidence_result.dropped),
            judge_disagreements=disagreements,
            uncertain_judgments=uncertain,
            false_positive_rate_by_control=self._feedback_store.false_positive_rates(
                context.workspace_id
            ),
        )
        return TrustPipelineResult(
            request_id=context.request_id,
            mode=context.mode,
            authority="advisory" if context.mode == "local" else "authoritative",
            stages_completed=PIPELINE_STAGES,
            findings=tuple(reviewed),
            dropped=evidence_result.dropped,
            human_review=tuple(human_review),
            metrics=metrics,
        )


def _judge_request_id(request_id: str, finding_id: str) -> str:
    digest = hashlib.sha256(f"{request_id}\0{finding_id}".encode()).hexdigest()
    return f"judge:{digest}"
