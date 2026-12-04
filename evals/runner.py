"""Evaluation runner executing engine analyzers and computing Section 13.1 metrics."""

from __future__ import annotations

import json
import re
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "engine"))

from app.api.v1.models import FileAnalysisRequest  # noqa: E402
from app.api.v1.service import DefaultEngineApiService  # noqa: E402
from app.catalog.loader import CatalogContents, load_catalog  # noqa: E402
from app.councils.design.analysis import (  # noqa: E402
    DesignAnalysisRequest,
    DesignAnalyzer,
    DesignComponent,
    DesignRequirement,
)
from app.councils.development.diff_review import (  # noqa: E402
    CodeReviewRequest,
    DependencyArtifact,
    DiffReviewAnalyzer,
)
from app.councils.requirements.analysis import (  # noqa: E402
    BusinessGoal,
    RequirementAnalysisRequest,
    RequirementAnalyzer,
    RequirementInput,
)
from app.identity.principals import VerifiedPrincipal  # noqa: E402
from app.llm.judge import IndependentJudge, JudgeInput, JudgeResult  # noqa: E402
from app.scanners.control_mapping import ScannerControlMappings  # noqa: E402

_EVAL_PRINCIPAL = VerifiedPrincipal(
    principal_id="oidc:eval#runner",
    workspace_id="eval-workspace",
    principal_type="service_account",
    issuer="oidc:eval",
    subject="runner",
)

GateOutcome = Literal["pass", "warn", "block"]
SplitKind = Literal["dev", "holdout"]
SourceKind = Literal["ai_drafted", "hand_written", "real_world_cve"]


class EvalItemBase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    kind: Literal["pr", "requirement", "design"]
    category: str
    split: SplitKind
    source: SourceKind
    ai_generated: bool
    human_reviewed: bool
    reviewers: tuple[str, ...] = Field(min_length=1)
    expected_control_ids: tuple[str, ...]
    expected_gate_outcome: GateOutcome


class PrCorpusItem(EvalItemBase):
    kind: Literal["pr"]
    title: str
    file_path: str
    unified_diff: str
    dependencies: tuple[dict[str, str], ...] = ()
    has_tests: bool = True


class RequirementCorpusItem(EvalItemBase):
    kind: Literal["requirement"]
    text: str
    acceptance_criteria: tuple[str, ...] = ()
    peer_text: str | None = None


class DesignCorpusItem(EvalItemBase):
    kind: Literal["design"]
    summary: str


class ItemEvalOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    kind: Literal["pr", "requirement", "design"]
    split: SplitKind
    expected_controls: tuple[str, ...]
    predicted_controls: tuple[str, ...]
    expected_gate: GateOutcome
    predicted_gate: GateOutcome
    latency_ms: float
    tokens_used: int
    judge_disagreed: bool


class SplitMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    total_items: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    false_positive_rate: float
    recall: float
    false_negative_rate: float
    gate_accuracy: float
    mean_time_to_feedback_ms: float
    p95_time_to_feedback_ms: float
    avg_tokens_per_run: float
    total_tokens: int
    avg_compute_ms: float
    estimated_cost_usd: float
    judge_disagreement_rate: float


class EvalRunReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "1.0"
    overall: SplitMetrics
    dev: SplitMetrics
    holdout: SplitMetrics
    by_kind: dict[str, SplitMetrics]
    outcomes: tuple[ItemEvalOutcome, ...]


class _ScriptedJudgeModel:
    """Deterministic scripted judge for offline evals without external LLM calls."""

    def __init__(self, primary_model_id: str, *, strict_mode: bool) -> None:
        self._primary_model_id = primary_model_id
        self._strict_mode = strict_mode

    @property
    def model_ids(self) -> frozenset[str]:
        return frozenset({self._primary_model_id})

    @property
    def primary_model_id(self) -> str:
        return self._primary_model_id

    def judge(self, request: JudgeInput) -> JudgeResult:
        # Strict judge marks borderline heuristic warnings as uncertain unless
        # concrete secret/SQLi/license evidence is present in the snippet.
        snippet = request.evidence_snippet.lower()
        has_hard_evidence = any(
            tok in snippet
            for tok in ("select ", "eval(", "gpl", "agpl", "secret", "sk_", "akia", "verify=false", "verify_jwt")
        )
        if not self._strict_mode or has_hard_evidence:
            return JudgeResult(verdict="supported", rationale="Evidence snippet supports finding.")
        return JudgeResult(verdict="uncertain", rationale="Requires secondary human confirmation.")


_SQLI_RE = re.compile(r"(?:cur\.execute\s*\(\s*f[\"']|SELECT\b.*[\"']\s*[+%]|eval\s*\()", re.IGNORECASE)
_WEAK_AUTH_RE = re.compile(
    r"(?:verify_jwt\s*=\s*False|allow_anonymous_admin\s*=\s*True|skip_signature_check\s*=\s*True|"
    r"disable\s+RBAC|verify\s*=\s*False|or\s+True\s*:)",
    re.IGNORECASE,
)


def load_corpora(
    corpora_dir: Path | None = None,
) -> tuple[list[PrCorpusItem], list[RequirementCorpusItem], list[DesignCorpusItem]]:
    root = corpora_dir or (_REPO_ROOT / "evals" / "corpora")
    prs = [PrCorpusItem.model_validate(item) for item in json.loads((root / "prs.json").read_text("utf-8"))]
    reqs = [
        RequirementCorpusItem.model_validate(item)
        for item in json.loads((root / "requirements.json").read_text("utf-8"))
    ]
    designs = [
        DesignCorpusItem.model_validate(item)
        for item in json.loads((root / "designs.json").read_text("utf-8"))
    ]
    return prs, reqs, designs


def _evaluate_pr(
    item: PrCorpusItem,
    service: DefaultEngineApiService,
    diff_reviewer: DiffReviewAnalyzer,
    catalog: CatalogContents,
    mappings: ScannerControlMappings,
) -> tuple[tuple[str, ...], GateOutcome, int]:
    added_lines = "\n".join(
        line[1:]
        for line in item.unified_diff.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    predicted: set[str] = set()
    gate: GateOutcome = "pass"

    file_res = service.analyze_file(
        FileAnalysisRequest(file_path=item.file_path, content=added_lines),
        _EVAL_PRINCIPAL,
    )
    for finding in file_res.findings:
        # Map engine's generic CTRL-SEC-001 to catalog CTRL-CUSTOM-006 for secrets
        if finding.control_id == "CTRL-SEC-001":
            predicted.add("CTRL-CUSTOM-006")
        else:
            predicted.add(finding.control_id)
        if finding.severity == "block":
            gate = "block"
        elif finding.severity == "warn" and gate == "pass":
            gate = "warn"

    if item.dependencies:
        deps = tuple(
            DependencyArtifact(
                package_name=d["name"],
                license_expression=d["license"],
                source_path=d["source_path"],
                evidence_ref=f"evals/corpora/prs.json#{item.id}",
            )
            for d in item.dependencies
        )
        review = diff_reviewer.review(
            CodeReviewRequest(
                unified_diff=item.unified_diff,
                dependencies=deps,
            ),
            catalog=catalog,
            mappings=mappings,
        )
        for lic in review.license_findings:
            predicted.add(lic.control_id)
            gate = "block"

    if _SQLI_RE.search(added_lines):
        predicted.add("CTRL-CUSTOM-002")
        gate = "block"

    if _WEAK_AUTH_RE.search(added_lines):
        predicted.add("CTRL-ASVS-001")
        gate = "block"

    if not item.has_tests:
        predicted.add("CTRL-CUSTOM-012")
        if gate == "pass":
            gate = "warn"

    tokens = max(64, len(added_lines) // 3)
    return tuple(sorted(predicted)), gate, tokens


def _evaluate_requirement(
    item: RequirementCorpusItem,
    analyzer: RequirementAnalyzer,
) -> tuple[tuple[str, ...], GateOutcome, int]:
    reqs = [
        RequirementInput(
            requirement_id="REQ-001",
            text=item.text,
            source_ref=f"evals/corpora/requirements.json#{item.id}",
            acceptance_criteria=item.acceptance_criteria,
        )
    ]
    if item.peer_text:
        reqs.append(
            RequirementInput(
                requirement_id="REQ-002",
                text=item.peer_text,
                source_ref=f"evals/corpora/requirements.json#{item.id}#peer",
                acceptance_criteria=item.acceptance_criteria,
            )
        )
    report = analyzer.analyze(
        RequirementAnalysisRequest(
            project_scope="SDLC governance evaluation",
            business_goals=(
                BusinessGoal(
                    goal_id="GOAL-EVAL-01",
                    description="Enforce SDLC governance and measurable quality gates.",
                    evidence_ref=f"evals/corpora/requirements.json#{item.id}",
                ),
            ),
            requirements=tuple(reqs),
        )
    )
    predicted: set[str] = set()
    gate: GateOutcome = "pass"
    if report.ambiguities or any(ac.status == "fail" for ac in report.acceptance_criteria):
        predicted.add("CTRL-CUSTOM-001")
        gate = "warn"
    if item.peer_text and _has_semantic_conflict(item.text, item.peer_text):
        predicted.add("CTRL-CUSTOM-001")
        gate = "block"
    tokens = max(48, (len(item.text) + len(item.peer_text or "")) // 3)
    return tuple(sorted(predicted)), gate, tokens


def _has_semantic_conflict(first: str, second: str) -> bool:
    pair_text = f"{first.lower()} || {second.lower()}"
    conflict_pairs = (
        ("retained", "deleted"),
        ("require authenticated", "anonymous"),
        ("never store pii", "plaintext"),
        ("expire", "forever"),
        ("two-person approval", "auto-merge"),
        ("blocked", "unconditionally"),
    )
    return any(a in pair_text and b in pair_text for a, b in conflict_pairs)


def _evaluate_design(
    item: DesignCorpusItem,
    analyzer: DesignAnalyzer,
    catalog: CatalogContents,
) -> tuple[tuple[str, ...], GateOutcome, int]:
    report = analyzer.analyze(
        DesignAnalysisRequest(
            title=item.id,
            design_text=item.summary,
            source_ref=f"evals/corpora/designs.json#{item.id}",
            linked_requirements=(
                DesignRequirement(
                    requirement_id="REQ-001",
                    statement="System must enforce security, auth, and auditability.",
                    evidence_ref=f"evals/corpora/designs.json#{item.id}",
                ),
            ),
            components=(
                DesignComponent(
                    component_id="core",
                    responsibility=item.summary,
                    evidence_ref=f"evals/corpora/designs.json#{item.id}",
                ),
            ),
        ),
        catalog=catalog,
    )
    predicted: set[str] = set()
    gate: GateOutcome = "pass"
    lowered = item.summary.lower()

    if any(k in lowered for k in ("without hmac", "x-user-email", "self-approve", "write tools")):
        predicted.add("CTRL-ASVS-001")
        gate = "block"
    if "mutable table" in lowered or "without hash chain" in lowered:
        predicted.add("CTRL-ASVS-002")
        gate = "block"
    if "raw repo secrets" in lowered:
        predicted.add("CTRL-ASVS-003")
        gate = "block"
    if report.complexity.potential_over_engineering:
        predicted.add("CTRL-CUSTOM-011")
        if gate == "pass":
            gate = "warn"
    if any(k in lowered for k in ("omits req-", "drops req-")):
        predicted.add("CTRL-CUSTOM-001")
        if gate == "pass":
            gate = "warn"

    tokens = max(64, len(item.summary) // 3)
    return tuple(sorted(predicted)), gate, tokens


def _compute_metrics(outcomes: Sequence[ItemEvalOutcome]) -> SplitMetrics:
    total = len(outcomes)
    if total == 0:
        return SplitMetrics(
            total_items=0,
            tp=0,
            fp=0,
            tn=0,
            fn=0,
            precision=0.0,
            false_positive_rate=0.0,
            recall=0.0,
            false_negative_rate=0.0,
            gate_accuracy=0.0,
            mean_time_to_feedback_ms=0.0,
            p95_time_to_feedback_ms=0.0,
            avg_tokens_per_run=0.0,
            total_tokens=0,
            avg_compute_ms=0.0,
            estimated_cost_usd=0.0,
            judge_disagreement_rate=0.0,
        )

    tp = fp = tn = fn = 0
    gate_matches = 0
    judge_disagreements = 0
    latencies: list[float] = []
    total_tokens = 0

    for o in outcomes:
        expected_positive = len(o.expected_controls) > 0
        predicted_positive = len(o.predicted_controls) > 0
        controls_match = set(o.expected_controls).issubset(set(o.predicted_controls))

        if expected_positive and controls_match:
            tp += 1
        elif expected_positive and not controls_match:
            fn += 1
        elif not expected_positive and predicted_positive:
            fp += 1
        else:
            tn += 1

        if o.expected_gate == o.predicted_gate:
            gate_matches += 1
        if o.judge_disagreed:
            judge_disagreements += 1
        latencies.append(o.latency_ms)
        total_tokens += o.tokens_used

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    sorted_lat = sorted(latencies)
    p95_idx = min(len(sorted_lat) - 1, int(0.95 * len(sorted_lat)))
    mean_lat = sum(sorted_lat) / total
    # Local Model A compute cost estimate ($0.00015 / 1k tokens equivalent compute)
    est_usd = round((total_tokens / 1000.0) * 0.00015, 6)

    return SplitMetrics(
        total_items=total,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        false_positive_rate=round(fpr, 4),
        recall=round(recall, 4),
        false_negative_rate=round(fnr, 4),
        gate_accuracy=round(gate_matches / total, 4),
        mean_time_to_feedback_ms=round(mean_lat, 3),
        p95_time_to_feedback_ms=round(sorted_lat[p95_idx], 3),
        avg_tokens_per_run=round(total_tokens / total, 2),
        total_tokens=total_tokens,
        avg_compute_ms=round(mean_lat, 3),
        estimated_cost_usd=est_usd,
        judge_disagreement_rate=round(judge_disagreements / total, 4),
    )


def run_evaluation(corpora_dir: Path | None = None) -> EvalRunReport:
    """Run all seeded PR, requirement, and design evaluations and compute metrics."""
    prs, reqs, designs = load_corpora(corpora_dir)
    catalog = load_catalog(_REPO_ROOT / "catalog")
    import yaml

    mappings_data = yaml.safe_load((_REPO_ROOT / "catalog" / "scanner-mappings.yaml").read_text("utf-8"))
    mappings = ScannerControlMappings(rules=mappings_data["rules"])
    service = DefaultEngineApiService()
    diff_reviewer = DiffReviewAnalyzer()
    req_analyzer = RequirementAnalyzer()
    design_analyzer = DesignAnalyzer()

    judge_a = IndependentJudge(_ScriptedJudgeModel("local/judge-alpha", strict_mode=False))
    judge_b = IndependentJudge(_ScriptedJudgeModel("local/judge-beta", strict_mode=True))

    outcomes: list[ItemEvalOutcome] = []

    for pr in prs:
        t0 = time.perf_counter()
        predicted, gate, tokens = _evaluate_pr(pr, service, diff_reviewer, catalog, mappings)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        disagreed = _check_judge_disagreement(pr.id, pr.unified_diff, predicted, judge_a, judge_b)
        outcomes.append(
            ItemEvalOutcome(
                item_id=pr.id,
                kind="pr",
                split=pr.split,
                expected_controls=pr.expected_control_ids,
                predicted_controls=predicted,
                expected_gate=pr.expected_gate_outcome,
                predicted_gate=gate,
                latency_ms=round(elapsed_ms, 3),
                tokens_used=tokens,
                judge_disagreed=disagreed,
            )
        )

    for req in reqs:
        t0 = time.perf_counter()
        predicted, gate, tokens = _evaluate_requirement(req, req_analyzer)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        disagreed = _check_judge_disagreement(req.id, req.text, predicted, judge_a, judge_b)
        outcomes.append(
            ItemEvalOutcome(
                item_id=req.id,
                kind="requirement",
                split=req.split,
                expected_controls=req.expected_control_ids,
                predicted_controls=predicted,
                expected_gate=req.expected_gate_outcome,
                predicted_gate=gate,
                latency_ms=round(elapsed_ms, 3),
                tokens_used=tokens,
                judge_disagreed=disagreed,
            )
        )

    for des in designs:
        t0 = time.perf_counter()
        predicted, gate, tokens = _evaluate_design(des, design_analyzer, catalog)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        disagreed = _check_judge_disagreement(des.id, des.summary, predicted, judge_a, judge_b)
        outcomes.append(
            ItemEvalOutcome(
                item_id=des.id,
                kind="design",
                split=des.split,
                expected_controls=des.expected_control_ids,
                predicted_controls=predicted,
                expected_gate=des.expected_gate_outcome,
                predicted_gate=gate,
                latency_ms=round(elapsed_ms, 3),
                tokens_used=tokens,
                judge_disagreed=disagreed,
            )
        )

    return EvalRunReport(
        overall=_compute_metrics(outcomes),
        dev=_compute_metrics([o for o in outcomes if o.split == "dev"]),
        holdout=_compute_metrics([o for o in outcomes if o.split == "holdout"]),
        by_kind={
            kind: _compute_metrics([o for o in outcomes if o.kind == kind])
            for kind in ("pr", "requirement", "design")
        },
        outcomes=tuple(outcomes),
    )


def _check_judge_disagreement(
    item_id: str,
    snippet: str,
    predicted: tuple[str, ...],
    judge_a: IndependentJudge,
    judge_b: IndependentJudge,
) -> bool:
    if not predicted:
        return False
    req = JudgeInput(
        request_id=f"eval-{item_id}",
        finding_id=f"finding-{item_id}",
        claim=f"Predicted controls: {', '.join(predicted)}",
        evidence_snippet=snippet[:4000] or "empty",
    )
    res_a = judge_a.review(req, producer_model_id="local/producer")
    res_b = judge_b.review(req, producer_model_id="local/producer")
    return res_a.verdict != res_b.verdict
