"""Stateless council orchestration with bounded execution. @req REQ-018"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from datetime import timedelta

from app.orchestrator.budgets import OrchestrationLimits
from app.orchestrator.contracts import (
    CouncilFinding,
    CouncilRunContext,
    EdgeCase,
    EscalationRecord,
    Event,
    HumanOpenItem,
    OrchestrationResult,
    StopReason,
    validate_council_report,
)
from app.orchestrator.interfaces import Clock, Council, DeepReasoningModel
from app.orchestrator.routing import RuleEngine
from app.orchestrator.severity import SeverityClassifier

logger = logging.getLogger(__name__)


class OrchestrationEngine:
    """Route and run councils without retaining request state between calls."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        councils: Mapping[str, Council],
        deep_reasoning: DeepReasoningModel,
        clock: Clock,
        limits: OrchestrationLimits,
        classifier: SeverityClassifier | None = None,
    ) -> None:
        self._rule_engine = rule_engine
        self._councils = councils
        self._deep_reasoning = deep_reasoning
        self._clock = clock
        self._limits = limits
        self._classifier = classifier or SeverityClassifier()

    def run(self, event: Event) -> OrchestrationResult:
        """Run bounded rounds, validating each report before retaining it."""
        route = self._rule_engine.route(event)
        missing = tuple(
            council_id for council_id in route.council_ids if council_id not in self._councils
        )
        if missing:
            raise ValueError(f"no council implementation registered for: {', '.join(missing)}")

        started = self._clock.now()
        if started.tzinfo is None or started.utcoffset() is None:
            raise ValueError("orchestration clock must return timezone-aware datetimes")
        monotonic_started = self._clock.monotonic()
        deadline = started + timedelta(seconds=self._limits.time_budget_seconds)
        findings_by_id: dict[str, CouncilFinding] = {}
        open_items_by_id: dict[str, HumanOpenItem] = {}
        escalations: list[EscalationRecord] = []
        tokens_used = 0
        rounds_completed = 0
        escalation_used = False
        severity = event.severity_hint or "low"
        stop_reason: StopReason = "hard_ceiling"

        for round_number in range(1, self._limits.hard_ceiling + 1):
            elapsed = self._elapsed(monotonic_started)
            if elapsed >= self._limits.time_budget_seconds:
                stop_reason = "time_budget"
                break
            if tokens_used >= self._limits.token_budget:
                stop_reason = "token_budget"
                break

            prior_ids = set(findings_by_id)
            round_finished = True
            for council_index, council_id in enumerate(route.council_ids):
                report_input = CouncilRunContext(
                    event=event,
                    round_number=round_number,
                    prior_findings=tuple(findings_by_id.values()),
                    remaining_tokens=max(0, self._limits.token_budget - tokens_used),
                    deadline=deadline,
                )
                raw_report = self._councils[council_id].run(report_input)
                report = validate_council_report(raw_report)
                tokens_used += report.token_usage
                for finding in report.findings:
                    prior = findings_by_id.get(finding.finding_id)
                    if prior is not None and prior != finding:
                        raise ValueError(f"council changed immutable finding {finding.finding_id}")
                    findings_by_id[finding.finding_id] = finding
                for item in report.open_items:
                    prior_item = open_items_by_id.get(item.item_id)
                    if prior_item is not None and prior_item != item:
                        raise ValueError(f"council changed open item {item.item_id}")
                    open_items_by_id[item.item_id] = item
                if report.edge_case is not None and not escalation_used:
                    escalations.append(self._escalate(event, council_id, report.edge_case))
                    escalation_used = True
                elapsed = self._elapsed(monotonic_started)
                budget_reached = (
                    tokens_used >= self._limits.token_budget
                    or elapsed >= self._limits.time_budget_seconds
                )
                if budget_reached and council_index < len(route.council_ids) - 1:
                    stop_reason = (
                        "token_budget"
                        if tokens_used >= self._limits.token_budget
                        else "time_budget"
                    )
                    round_finished = False
                    break

            if round_finished:
                rounds_completed = round_number
            else:
                break

            severity = self._classifier.classify(
                tuple(findings_by_id.values()),
                event.severity_hint,
            )
            current_limit = self._limits.max_rounds(severity)
            elapsed = self._elapsed(monotonic_started)
            if tokens_used >= self._limits.token_budget:
                stop_reason = "token_budget"
                break
            if elapsed >= self._limits.time_budget_seconds:
                stop_reason = "time_budget"
                break
            if set(findings_by_id) == prior_ids:
                stop_reason = "converged"
                break
            if round_number >= current_limit:
                stop_reason = (
                    "hard_ceiling" if round_number >= self._limits.hard_ceiling else "round_limit"
                )
                break

        findings = tuple(findings_by_id.values())
        human_review_required = (
            severity == "critical" or bool(open_items_by_id) or stop_reason != "converged"
        )
        partial = stop_reason != "converged"
        if (partial or human_review_required) and not open_items_by_id:
            is_critical = severity == "critical"
            item = HumanOpenItem(
                item_id=f"stop-{event.request_id}",
                summary=(
                    "Critical result requires human review"
                    if is_critical
                    else "Orchestration stopped before convergence"
                ),
                reason=(
                    "Critical severity requires mandatory human review."
                    if is_critical
                    else f"Execution stopped because of {stop_reason}. Human review is required."
                ),
            )
            open_items_by_id[item.item_id] = item
        final_open_items = tuple(open_items_by_id.values())
        elapsed = self._elapsed(monotonic_started)
        result = OrchestrationResult(
            request_id=event.request_id,
            route_rule=route.rule_name,
            tier=route.tier,
            stages=route.stages,
            rounds_completed=rounds_completed,
            max_rounds=self._limits.max_rounds(severity),
            stop_reason=stop_reason,
            partial=partial,
            human_review_required=human_review_required,
            findings=findings,
            open_items=final_open_items,
            escalations=tuple(escalations),
            tokens_used=tokens_used,
            elapsed_seconds=elapsed,
        )
        logger.info(
            "orchestration completed",
            extra={
                "request_id": event.request_id,
                "route_rule": route.rule_name,
                "rounds_completed": rounds_completed,
                "stop_reason": stop_reason,
                "findings_count": len(findings),
                "tokens_used": tokens_used,
                "human_review_required": human_review_required,
            },
        )
        for escalation in result.escalations:
            logger.warning(
                "council edge case escalated",
                extra={
                    "request_id": escalation.request_id,
                    "council_id": escalation.council_id,
                    "reason": escalation.reason,
                    "guidance": escalation.guidance,
                },
            )
        return result

    def _escalate(
        self,
        event: Event,
        council_id: str,
        edge_case: EdgeCase,
    ) -> EscalationRecord:
        """Make and record the single allowed deep-reasoning call."""
        guidance = self._deep_reasoning.advise(
            event.request_id,
            event,
            council_id,
            edge_case.reason,
        )
        record = EscalationRecord(
            request_id=event.request_id,
            council_id=council_id,
            reason=edge_case.reason,
            guidance=guidance,
            created_at=self._clock.now(),
            citations=edge_case.citations,
        )
        return record

    def _elapsed(self, started: float) -> float:
        """Return elapsed monotonic seconds without wall-clock adjustment risk."""
        return max(0.0, self._clock.monotonic() - started)
