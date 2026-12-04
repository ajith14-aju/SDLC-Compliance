"""Layer 1 event routing and bounded orchestration tests. @req REQ-018"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.orchestrator.budgets import OrchestrationLimits
from app.orchestrator.contracts import (
    CouncilFinding,
    CouncilReport,
    EdgeCase,
    Event,
    EvidenceCitation,
)
from app.orchestrator.engine import OrchestrationEngine
from app.orchestrator.routing import RuleEngine
from app.orchestrator.severity import SeverityClassifier
from app.orchestrator.tier0 import InProcessQueue, SQLiteStore, Worker

CONFIG = Path(__file__).resolve().parents[1] / "app" / "resources" / "orchestration.yaml"
ROUTING = RuleEngine.from_yaml(CONFIG)


class FakeClock:
    """Mutable UTC clock for budget boundary tests."""

    def __init__(self, tick_seconds: float = 0) -> None:
        self.current = datetime.now(UTC)
        self.tick_seconds = tick_seconds
        self.elapsed = 0.0

    def now(self) -> datetime:
        self.current = max(self.current, datetime.now(UTC))
        value = self.current
        self.current += timedelta(seconds=self.tick_seconds)
        return value

    def monotonic(self) -> float:
        value = self.elapsed
        self.elapsed += self.tick_seconds
        return value


class FakeCouncil:
    """Return queued reports, then repeat the final one."""

    def __init__(self, reports: list[CouncilReport]) -> None:
        self.reports = reports
        self.calls = 0

    def run(self, request: object) -> CouncilReport:
        del request
        self.calls += 1
        index = min(self.calls - 1, len(self.reports) - 1)
        return self.reports[index]


class FakeDeepReasoner:
    """Capture one escalation call and return deterministic guidance."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []

    def advise(
        self,
        request_id: str,
        event: Event,
        council_id: str,
        reason: str,
    ) -> str:
        assert request_id == event.request_id
        self.calls.append((request_id, council_id, reason))
        return "Preserve the evidence and request human review."


def event(
    request_id: str = "req-1",
    event_type: str = "commit",
    **overrides: object,
) -> Event:
    """Build a representative validated orchestration event."""
    data: dict[str, object] = {
        "request_id": request_id,
        "event_type": event_type,
        "repository": "example/service",
        "branch": "feature/change",
    }
    data.update(overrides)
    return Event.model_validate(data)


def cited_finding(
    finding_id: str,
    severity: str = "low",
) -> CouncilFinding:
    """Build a council finding with explicit file-line evidence."""
    evidence_ref = f"sha256:{finding_id}"
    return CouncilFinding(
        finding_id=finding_id,
        control_id="CTRL-SEC-001",
        severity=severity,  # type: ignore[arg-type]
        file="src/service.py",
        line=12,
        evidence_ref=evidence_ref,
        explanation="Review required.",
        suggested_fix="Verify the implementation and add a regression test.",
        confidence=0.8,
        citations=(
            EvidenceCitation(kind="evidence", reference=evidence_ref),
            EvidenceCitation(
                kind="file_line",
                reference="src/service.py:12",
                file="src/service.py",
                line=12,
            ),
        ),
    )


def engine_for(
    councils: dict[str, FakeCouncil],
    clock: FakeClock | None = None,
    limits: OrchestrationLimits | None = None,
    reasoner: FakeDeepReasoner | None = None,
) -> tuple[OrchestrationEngine, FakeDeepReasoner]:
    """Construct an engine with injected fakes and the checked-in route table."""
    model = reasoner or FakeDeepReasoner()
    instance = OrchestrationEngine(
        rule_engine=ROUTING,
        councils=councils,
        deep_reasoning=model,
        clock=clock or FakeClock(),
        limits=limits or OrchestrationLimits(),
    )
    return instance, model


def test_yaml_routing_tiers_commit_main_pr_and_change_events() -> None:
    commit_route = ROUTING.route(event())
    main_route = ROUTING.route(
        event(
            "pr-main",
            "pull_request",
            target_branch="main",
        )
    )
    rc_route = ROUTING.route(event("rc", "tag", release_candidate=True))
    audit_route = ROUTING.route(event("audit-pr", "pull_request", audit=True))
    requirement_route = ROUTING.route(event("req-change", "requirement_changed"))

    assert commit_route.tier == "fast"
    assert commit_route.council_ids == ("fast_scanners", "light_check")
    assert main_route.tier == "full"
    assert "release" in main_route.stages
    assert rc_route.tier == "full"
    assert audit_route.tier == "full"
    assert "audit" in audit_route.stages
    assert len(audit_route.council_ids) == 8
    assert requirement_route.stages == ("requirements", "design", "security")


def test_round_limits_are_severity_tiered_and_critical_uses_ceiling() -> None:
    limits = OrchestrationLimits(
        severity_rounds={"low": 2, "medium": 3, "high": 5},
        hard_ceiling=7,
    )
    classifier = SeverityClassifier()

    assert [limits.max_rounds(level) for level in ("low", "medium", "high", "critical")] == [
        2,
        3,
        5,
        7,
    ]
    assert classifier.classify((cited_finding("critical", "critical"),)) == "critical"


def test_convergence_stops_after_no_new_findings() -> None:
    council = FakeCouncil([CouncilReport()])
    engine, _ = engine_for({"fast_scanners": council, "light_check": council})

    result = engine.run(event())

    assert result.stop_reason == "converged"
    assert result.rounds_completed == 1
    assert not result.partial


def test_token_budget_stop_returns_partial_human_routed_result() -> None:
    council = FakeCouncil([CouncilReport(findings=(cited_finding("f-1"),), token_usage=10)])
    engine, _ = engine_for(
        {"fast_scanners": council, "light_check": council},
        limits=OrchestrationLimits(token_budget=10),
    )

    result = engine.run(event())

    assert result.stop_reason == "token_budget"
    assert result.partial
    assert result.human_review_required
    assert result.open_items
    assert all(item.routed_to == "human" for item in result.open_items)


def test_time_budget_stops_before_running_councils() -> None:
    council = FakeCouncil([CouncilReport()])
    engine, _ = engine_for(
        {"fast_scanners": council, "light_check": council},
        clock=FakeClock(tick_seconds=2),
        limits=OrchestrationLimits(time_budget_seconds=1),
    )

    result = engine.run(event())

    assert result.stop_reason == "time_budget"
    assert result.rounds_completed == 0
    assert result.partial
    assert council.calls == 0


def test_hard_ceiling_stops_critical_case_and_requires_human_review() -> None:
    security_council = FakeCouncil(
        [
            CouncilReport(findings=(cited_finding("critical-1", "critical"),)),
            CouncilReport(findings=(cited_finding("critical-2", "critical"),)),
        ]
    )
    second_council = FakeCouncil([CouncilReport()])
    engine, _ = engine_for(
        {"fast_scanners": security_council, "light_check": second_council},
        limits=OrchestrationLimits(hard_ceiling=2),
    )

    result = engine.run(event())

    assert result.stop_reason == "hard_ceiling"
    assert result.rounds_completed == 2
    assert result.max_rounds == 2
    assert result.human_review_required
    assert security_council.calls == 2


def test_critical_convergence_still_routes_mandatory_human_review() -> None:
    council = FakeCouncil([CouncilReport()])
    engine, _ = engine_for(
        {"fast_scanners": council, "light_check": FakeCouncil([CouncilReport()])}
    )

    result = engine.run(event(severity_hint="critical"))

    assert result.stop_reason == "converged"
    assert not result.partial
    assert result.human_review_required
    assert result.open_items
    assert result.open_items[0].routed_to == "human"


def test_escalation_is_called_once_logged_and_returned(caplog: pytest.LogCaptureFixture) -> None:
    edge = EdgeCase(
        reason="The evidence format is outside the configured rules.",
        citations=(EvidenceCitation(kind="evidence", reference="evidence://run/12"),),
    )
    councils = {
        "fast_scanners": FakeCouncil([CouncilReport(edge_case=edge)]),
        "light_check": FakeCouncil([CouncilReport(edge_case=edge)]),
    }
    engine, reasoner = engine_for(councils)

    with caplog.at_level(logging.WARNING):
        result = engine.run(event())

    assert len(reasoner.calls) == 1
    assert len(result.escalations) == 1
    assert result.escalations[0].reason == edge.reason
    escalation_log = next(
        record for record in caplog.records if record.getMessage() == "council edge case escalated"
    )
    assert escalation_log.guidance == result.escalations[0].guidance
    assert escalation_log.reason == edge.reason


def test_replay_with_same_request_id_returns_stored_result(tmp_path: Path) -> None:
    council = FakeCouncil([CouncilReport()])
    clock = FakeClock()
    engine, _ = engine_for(
        {"fast_scanners": council, "light_check": council},
        clock=clock,
    )
    store = SQLiteStore(tmp_path / "orchestration.sqlite3")
    queue = InProcessQueue()
    worker = Worker(store, queue, engine, clock, OrchestrationLimits())
    request = event()

    first = worker.submit(request)
    duplicate = worker.submit(request)
    assert first.queued and duplicate.queued
    assert worker.run_once()
    replay = worker.submit(request)

    assert replay.result is not None
    assert not replay.queued
    assert council.calls == 2
    assert store.job_status(request.request_id) == "complete"
    with pytest.raises(ValueError, match="different event payload"):
        worker.submit(event("req-1", "tag"))


def test_invalid_finding_evidence_is_rejected_before_result_creation() -> None:
    with pytest.raises(ValueError, match="file_line citations"):
        EvidenceCitation(kind="file_line", reference="missing-location")
