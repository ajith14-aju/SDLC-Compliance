"""Scanner-first security council contract and escalation tests. @req REQ-020"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.catalog.control_models import Control
from app.councils import (
    CompetitiveCouncil,
    SecurityCouncil,
    SecurityFinding,
    WorkerAgent,
    WorkerConfig,
)
from app.councils.contracts import AgentPrompt
from app.memory.blackboard import CouncilBlackboard
from app.memory.repository import CouncilPrincipal, Tier0SQLiteStore
from app.orchestrator.budgets import OrchestrationLimits
from app.orchestrator.contracts import CouncilRunContext, Event
from app.orchestrator.engine import OrchestrationEngine
from app.orchestrator.routing import RouteRule, RoutingFile, RuleEngine
from app.orchestrator.scanner_gate import ScannerGateResult
from app.orchestrator.security_council import ScannerSecurityCouncil
from app.scanners.ingest import IngestionError
from app.scanners.normalize import NormalizedFinding
from pydantic import BaseModel, ValidationError

EVIDENCE_REF = "sha256:" + "a" * 64


class RecordingLLM:
    """Return one schema-shaped response per worker while recording call order."""

    def __init__(
        self,
        events: list[str],
        outputs: dict[str, dict[str, object]],
    ) -> None:
        self.events = events
        self.outputs = outputs

    def complete(self, prompt: AgentPrompt, output_schema: type[BaseModel]) -> object:
        assert output_schema.__name__ == "AgentOutput"
        agent_id = prompt.agent_id
        phase = prompt.phase
        self.events.append(f"llm:{phase}")
        return self.outputs[agent_id]


def _control() -> Control:
    return Control(
        control_id="CTRL-SEC-001",
        framework="company",
        framework_version="1.0.0",
        source_ref="SEC-001",
        title="Require authorization",
        paraphrase="Requests must be authorized.",
        sdlc_stage="development",
        owner_council="security",
        check_type="automated",
        evidence_source="Scanner result",
        severity="high",
        enforcement="warn",
        params={"finding_category": "other"},
        remediation_hint="Add an authorization check and a regression test.",
        ai_generated=False,
        verified_by="principal:security-reviewer",
        verified_on="2026-01-01",
        source_url="https://example.invalid/control",
    )


def _scanner_finding() -> NormalizedFinding:
    return NormalizedFinding(
        control_id="CTRL-SEC-001",
        rule_id="SAST-001",
        level="error",
        enforcement="warn",
        severity="high",
        file="src/handler.py",
        line=12,
        summary="Authorization check is missing.",
        tool="Semgrep",
        tools=("Semgrep",),
        evidence_ref=EVIDENCE_REF,
        evidence_refs=(EVIDENCE_REF,),
        raw_report_ref="sha256:" + "b" * 64,
        raw_report_refs=("sha256:" + "b" * 64,),
        fingerprint="sha256:" + "c" * 64,
        similar_group_id="sha256:" + "d" * 64,
        reachability="unknown",
        exposure="development",
        exploit_known=False,
        risk_score=5.5,
    )


def _request() -> CouncilRunContext:
    return CouncilRunContext(
        event=Event(
            request_id="security-run-1",
            event_type="pull_request",
            repository="example/service",
            branch="feature/auth",
            target_branch="main",
        ),
        round_number=1,
        prior_findings=(),
        remaining_tokens=1000,
        deadline=datetime.now(UTC) + timedelta(minutes=5),
    )


def _make_council(
    tmp_path: Path,
    events: list[str],
    *,
    outputs: dict[str, dict[str, object]] | None = None,
    scanner_errors: tuple[IngestionError, ...] = (),
    scanner_finding: NormalizedFinding | None = None,
) -> ScannerSecurityCouncil:
    store = Tier0SQLiteStore(str(tmp_path / "security.sqlite"))
    store.create_schema()
    blackboard = CouncilBlackboard(
        store,
        CouncilPrincipal(council_id="security", agent_id="council-runner"),
    )
    finding = {
        "control_id": "CTRL-SEC-001",
        "severity": "high",
        "file": "src/handler.py",
        "line": 12,
        "evidence_ref": EVIDENCE_REF,
        "explanation": "The handler reaches a protected action before authorization.",
        "suggested_fix": "Check the caller's permission before performing the action.",
        "confidence": 0.91,
    }
    worker_outputs = outputs or {
        "producer": {
            "agent_id": "producer",
            "summary": "Reviewed deterministic scanner evidence.",
            "security_findings": [finding],
        },
        "challenger": {
            "agent_id": "challenger",
            "summary": "Challenge completed.",
            "unplanned_edge_case": {
                "statement": "A generated route may bypass the handler-level check.",
                "citations": [
                    {"kind": "evidence", "reference": EVIDENCE_REF},
                ],
            },
        },
    }
    llm = RecordingLLM(events, worker_outputs)
    workers = (
        WorkerAgent(
            WorkerConfig(
                agent_id="producer",
                role="security producer",
                model="local/private-general",
                prompt_variant="report mapped findings",
            ),
            llm,
        ),
        WorkerAgent(
            WorkerConfig(
                agent_id="challenger",
                role="security challenger",
                model="local/private-security",
                prompt_variant="challenge evidence-backed findings",
            ),
            llm,
        ),
    )
    strategy = CompetitiveCouncil(
        "security",
        workers,
        blackboard,
        blue_agent_id="producer",
        red_agent_id="challenger",
    )
    domain_council = SecurityCouncil(strategy, {"CTRL-SEC-001": _control()})

    def preflight(request: CouncilRunContext) -> ScannerGateResult:
        assert request.event.request_id == "security-run-1"
        events.append("scanner")
        return ScannerGateResult(
            run_id="scan-run-1",
            mode="ci",
            authority="authoritative",
            authority_label="AUTHORITATIVE - CI GATE",
            decision="warn",
            findings=(scanner_finding or _scanner_finding(),),
            finding_decisions=("warn",),
            errors=scanner_errors,
            exit_code=0,
        )

    return ScannerSecurityCouncil(
        domain_council,
        preflight,
    )


def test_security_council_runs_scanners_first_and_emits_full_finding(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    council = _make_council(tmp_path, events)

    report = council.run(_request())

    assert events[0] == "scanner"
    assert events[1].startswith("llm:")
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.control_id == "CTRL-SEC-001"
    assert finding.severity == "high"
    assert finding.file == "src/handler.py"
    assert finding.line == 12
    assert finding.evidence_ref == EVIDENCE_REF
    assert finding.explanation
    assert finding.suggested_fix
    assert finding.confidence == 0.91
    assert report.edge_case is not None
    assert report.edge_case.reason == "A generated route may bypass the handler-level check."


def test_security_council_rejects_model_finding_with_unseen_evidence(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    invalid = {
        "control_id": "CTRL-SEC-001",
        "severity": "high",
        "file": "src/handler.py",
        "line": 12,
        "evidence_ref": "sha256:" + "e" * 64,
        "explanation": "Unsupported claim.",
        "suggested_fix": "Make a change.",
        "confidence": 0.8,
    }
    outputs = {
        "producer": {
            "agent_id": "producer",
            "summary": "Review finished.",
            "security_findings": [invalid],
        },
        "challenger": {"agent_id": "challenger", "summary": "Challenge finished."},
    }
    council = _make_council(tmp_path, events, outputs=outputs)

    with pytest.raises(ValueError, match="evidence not supplied"):
        council.run(_request())


def test_security_council_accepts_requirement_id_evidence(tmp_path: Path) -> None:
    events: list[str] = []
    requirement_finding = _scanner_finding().model_copy(
        update={"file": "docs/requirements/REQ-009.md", "line": 8}
    )
    security_finding = {
        "control_id": "CTRL-SEC-001",
        "severity": "high",
        "requirement_id": "REQ-009",
        "evidence_ref": EVIDENCE_REF,
        "explanation": "The requirement omits a required authorization check.",
        "suggested_fix": "Add the authorization requirement and test criteria.",
        "confidence": 0.84,
    }
    outputs = {
        "producer": {
            "agent_id": "producer",
            "summary": "Requirement evidence reviewed.",
            "security_findings": [security_finding],
        },
        "challenger": {"agent_id": "challenger", "summary": "Challenge completed."},
    }
    council = _make_council(
        tmp_path,
        events,
        outputs=outputs,
        scanner_finding=requirement_finding,
    )

    report = council.run(_request())

    assert len(report.findings) == 1
    assert report.findings[0].requirement_id == "REQ-009"
    assert report.findings[0].file is None


def test_invalid_scanner_report_stops_before_any_model_call(tmp_path: Path) -> None:
    events: list[str] = []
    council = _make_council(
        tmp_path,
        events,
        scanner_errors=(
            IngestionError(
                tool_name="Semgrep",
                code="invalid_sarif",
                message="SARIF report could not be parsed.",
            ),
        ),
    )

    report = council.run(_request())

    assert events == ["scanner"]
    assert report.findings == ()
    assert len(report.open_items) == 1


def test_scanner_evidence_cannot_lower_catalog_severity(tmp_path: Path) -> None:
    events: list[str] = []
    lower_severity = _scanner_finding().model_copy(update={"severity": "medium"})
    council = _make_council(
        tmp_path,
        events,
        scanner_finding=lower_severity,
    )

    with pytest.raises(ValueError, match="lowers catalog severity"):
        council.run(_request())

    assert events == ["scanner"]


def test_unplanned_edge_case_reaches_high_level_deep_reasoning_once(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    council = _make_council(tmp_path, events)

    class FixedClock:
        def now(self) -> datetime:
            return datetime.now(UTC)

        def monotonic(self) -> float:
            return time.monotonic()

    class DeepReasoner:
        def __init__(self) -> None:
            self.calls = 0

        def advise(self, request_id: str, event: Event, council_id: str, reason: str) -> str:
            assert request_id == event.request_id
            assert council_id == "security"
            assert reason == "A generated route may bypass the handler-level check."
            self.calls += 1
            return "Request an authorization test for generated routes."

    routing = RuleEngine(
        RoutingFile(
            rules=(
                RouteRule(
                    name="security-review",
                    event_types=("pull_request",),
                    tier="full",
                    councils=("security",),
                ),
            ),
            stage_councils={},
        )
    )
    reasoner = DeepReasoner()
    engine = OrchestrationEngine(
        rule_engine=routing,
        councils={"security": council},
        deep_reasoning=reasoner,
        clock=FixedClock(),
        limits=OrchestrationLimits(),
    )

    result = engine.run(
        Event(
            request_id="security-run-1",
            event_type="pull_request",
            repository="example/service",
            branch="feature/auth",
            target_branch="main",
        )
    )

    assert result.stop_reason == "converged"
    assert len(result.escalations) == 1
    assert reasoner.calls == 1


def test_security_finding_requires_either_file_line_or_requirement_id() -> None:
    with pytest.raises(ValueError, match="file/line or a requirement ID"):
        SecurityFinding(
            control_id="CTRL-SEC-001",
            severity="high",
            evidence_ref=EVIDENCE_REF,
            explanation="Evidence-backed explanation.",
            suggested_fix="Fix it.",
            confidence=0.7,
        )


def test_security_finding_rejects_non_finite_confidence() -> None:
    with pytest.raises(ValidationError):
        SecurityFinding(
            control_id="CTRL-SEC-001",
            severity="high",
            file="src/handler.py",
            line=12,
            evidence_ref=EVIDENCE_REF,
            explanation="Evidence-backed explanation.",
            suggested_fix="Fix it.",
            confidence=float("nan"),
        )
