"""Reusable local orchestration, recording, and private council state. @req REQ-020"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from threading import Lock
from typing import Literal, Protocol

from pydantic import BaseModel

from app.councils.agents import WorkerAgent
from app.councils.contracts import (
    AgentOutput,
    AgentPrompt,
    CouncilMode,
    CouncilOutcome,
    CouncilSessionEvent,
    CouncilStopReason,
    CouncilTask,
    HumanOpenItem,
    RuleDecision,
)
from app.ledger.hashchain import LedgerSink
from app.ledger.recording import CouncilRecorder, DecisionProvenance


class PrivateBlackboard(Protocol):
    """Council-scoped write API; this protocol intentionally exposes no central writes."""

    @property
    def council_id(self) -> str:
        """Return the isolated namespace associated with this blackboard."""

    def write_private(self, what: dict[str, object], why: str, evidence: tuple[str, ...]) -> object:
        """Append one private version to this council's namespace."""


class CouncilRule(Protocol):
    """One deterministic rule that may resolve a task without an LLM call."""

    def evaluate(self, task: CouncilTask) -> RuleDecision | None:
        """Return a schema-valid decision when the rule fully resolves the task."""


class RuleBasedOrchestrator:
    """Evaluate deterministic rules in order and escalate unmatched work to workers."""

    def __init__(self, rules: Sequence[CouncilRule] = ()) -> None:
        self._rules = tuple(rules)

    def resolve(self, task: CouncilTask) -> RuleDecision | None:
        """Return the first matching rule decision or request LLM escalation."""
        for rule in self._rules:
            result = rule.evaluate(task)
            if result is not None:
                return result
        return None


class SessionEventSink(Protocol):
    """Optional local sink for persisting validated council session events."""

    def write(self, event: CouncilSessionEvent) -> None:
        """Persist one local session event."""


class LedgerSessionEventSink:
    """Persist local council actions and decisions through the signed ledger interface."""

    def __init__(self, ledger: LedgerSink) -> None:
        self._ledger = ledger

    def write(self, event: CouncilSessionEvent) -> None:
        """Append a detailed council action or provenance-bound final decision."""
        details = json.loads(event.model_dump_json())
        if not isinstance(details, dict):
            raise ValueError("council session record must serialize to an object")
        timestamp = datetime.now(UTC).isoformat()
        if event.event_type == "agent_response":
            if event.agent_id is None or event.phase is None:
                raise ValueError("agent session records require agent and phase identifiers")
            CouncilRecorder(self._ledger, event.council_id, event.agent_id).record_action(
                f"{event.phase}_response",
                details,
                event.reasoning,
                timestamp,
            )
            return
        if event.outcome is None:
            raise ValueError("council decision session record requires an outcome")
        provenance = DecisionProvenance(
            model_version=event.model_version,
            prompt_hash=event.prompt_hash,
            tool_versions=event.tool_versions,
            input_hashes=event.input_hashes,
        )
        CouncilRecorder(self._ledger, event.council_id, "council-orchestrator").record_decision(
            event.outcome.decision or "council_review",
            details,
            event.reasoning,
            provenance,
            timestamp,
        )


class LocalSessionRecorder:
    """Record structured council actions locally, optionally forwarding to a local sink."""

    def __init__(self, sink: SessionEventSink | None = None) -> None:
        self._sink = sink
        self._events: list[CouncilSessionEvent] = []
        self._lock = Lock()

    @property
    def events(self) -> tuple[CouncilSessionEvent, ...]:
        """Return an immutable snapshot of records in insertion order."""
        with self._lock:
            return tuple(self._events)

    def record(self, event: CouncilSessionEvent) -> None:
        """Retain the event locally and forward it to the configured local sink."""
        with self._lock:
            self._events.append(event)
        if self._sink is not None:
            self._sink.write(event)


class StopContext(BaseModel):
    """State offered to strategy stop hooks after each worker action or round."""

    task: CouncilTask
    round_number: int
    token_usage: int
    quality_score: float


class StopDecision(BaseModel):
    """A stop-rule result with an explicit human-review requirement."""

    reason: Literal["budget_exhausted", "round_ceiling"]
    human_review_required: bool = True


class StopRule(Protocol):
    """Hook for council-specific deterministic stop conditions."""

    def evaluate(self, context: StopContext) -> StopDecision | None:
        """Return a stop decision when a configured limit has been reached."""


class BudgetStopRule:
    """Stop when cumulative model-reported usage reaches the task budget."""

    def evaluate(self, context: StopContext) -> StopDecision | None:
        if context.token_usage >= context.task.token_budget:
            return StopDecision(reason="budget_exhausted")
        return None


class RoundCeilingStopRule:
    """Stop when the orchestrator-supplied round ceiling has been reached."""

    def evaluate(self, context: StopContext) -> StopDecision | None:
        if context.round_number >= context.task.max_rounds:
            return StopDecision(reason="round_ceiling")
        return None


class BaseCouncil:
    """Shared local council runtime with deterministic rules and LLM escalation."""

    mode: CouncilMode = "base"

    def __init__(
        self,
        council_id: str,
        workers: Sequence[WorkerAgent],
        blackboard: PrivateBlackboard,
        *,
        rule_orchestrator: RuleBasedOrchestrator | None = None,
        recorder: LocalSessionRecorder | None = None,
        stop_rules: Sequence[StopRule] | None = None,
    ) -> None:
        if not council_id.strip():
            raise ValueError("council_id must be non-empty")
        if blackboard.council_id != council_id:
            raise ValueError("private blackboard namespace must match council_id")
        if not workers:
            raise ValueError("a council must have at least one worker")
        worker_ids = [worker.config.agent_id for worker in workers]
        if len(set(worker_ids)) != len(worker_ids):
            raise ValueError("worker agent IDs must be unique")
        self.council_id = council_id
        self.workers = {worker.config.agent_id: worker for worker in workers}
        self.blackboard = blackboard
        self.rule_orchestrator = rule_orchestrator or RuleBasedOrchestrator()
        self.recorder = recorder or LocalSessionRecorder()
        self.stop_rules = tuple(
            stop_rules if stop_rules is not None else (BudgetStopRule(), RoundCeilingStopRule())
        )

    def run(self, task: CouncilTask) -> CouncilOutcome:
        """Resolve by deterministic rule first, otherwise run the strategy."""
        rule_decision = self.rule_orchestrator.resolve(task)
        if rule_decision is not None:
            if rule_decision.output.agent_id != "rule-engine":
                raise ValueError("rule decisions must identify their actor as rule-engine")
            output = rule_decision.output
            outcome = CouncilOutcome(
                council_id=self.council_id,
                mode=self.mode,
                decision=output.recommendation,
                decision_basis="rule",
                outputs=(output,),
                findings=output.findings,
                counter_findings=output.counter_findings,
                tradeoffs=output.tradeoffs,
                rejected_alternatives=output.rejected_alternatives,
                stop_reason="rule_resolved",
                token_usage=0,
            )
            self._record_rule_decision(task, rule_decision, outcome)
            return outcome
        return self._run_strategy(task)

    def _run_strategy(self, task: CouncilTask) -> CouncilOutcome:
        """Default base strategy: one lead-worker analysis."""
        agent_id = next(iter(self.workers))
        prompt, output = self.workers[agent_id].run(task, "analysis")
        self._retain_output(task, prompt, output)
        stop = self._stop_decision(task, 0, output.token_usage, output.quality_score)
        stop_reason: CouncilStopReason = "completed" if stop is None else stop.reason
        open_items = (
            (self._human_item(f"Council stopped before review completed ({stop.reason})."),)
            if stop is not None and stop.human_review_required
            else ()
        )
        outcome = CouncilOutcome(
            council_id=self.council_id,
            mode="base",
            decision=output.recommendation,
            decision_basis="none",
            outputs=(output,),
            findings=output.findings,
            counter_findings=output.counter_findings,
            tradeoffs=output.tradeoffs,
            rejected_alternatives=output.rejected_alternatives,
            token_usage=output.token_usage,
            stop_reason=stop_reason,
            human_open_items=open_items,
            human_review_required=bool(open_items),
        )
        self._finish(task, outcome)
        return outcome

    def _ask(
        self,
        agent_id: str,
        task: CouncilTask,
        phase: str,
        context: tuple[AgentOutput, ...] = (),
        remaining_token_budget: int | None = None,
    ) -> tuple[AgentPrompt, AgentOutput]:
        """Invoke a configured worker without side effects for safe parallel fan-out."""
        try:
            worker = self.workers[agent_id]
        except KeyError as error:
            raise ValueError(f"unknown worker agent {agent_id!r}") from error
        return worker.run(task, phase, context, remaining_token_budget)

    def _retain_output(self, task: CouncilTask, prompt: AgentPrompt, output: AgentOutput) -> None:
        """Record a validated response and post it only to the private blackboard."""
        prompt_hash = _sha256(prompt.model_dump_json())
        task_hash = _sha256(f"{task.task_id}\n{task.objective}\n{task.scope}")
        data_hash = _sha256(prompt.data_block)
        context_hash = _sha256(prompt.context_block)
        event = CouncilSessionEvent(
            event_type="agent_response",
            council_id=self.council_id,
            task_id=task.task_id,
            agent_id=output.agent_id,
            phase=prompt.phase,
            model_version=prompt.model,
            prompt_hash=f"sha256:{prompt_hash}",
            input_hashes={
                "task": f"sha256:{task_hash}",
                "data_block": f"sha256:{data_hash}",
                "context": f"sha256:{context_hash}",
            },
            tool_versions=task.tool_versions,
            response=output,
            reasoning=output.summary,
        )
        self.recorder.record(event)
        self.blackboard.write_private(
            {
                "task_id": task.task_id,
                "agent_id": output.agent_id,
                "phase": prompt.phase,
                "response": json.loads(output.model_dump_json()),
            },
            output.summary,
            (f"sha256:{data_hash}",),
        )

    def _finish(self, task: CouncilTask, outcome: CouncilOutcome) -> None:
        """Record and privately publish the strategy's validated final decision."""
        serialized = outcome.model_dump_json()
        prompt_hash = _sha256(f"{self.council_id}\n{task.objective}\n{outcome.mode}")
        task_hash = _sha256(f"{task.task_id}\n{task.objective}\n{task.scope}")
        data_hashes = tuple(_sha256(block.content) for block in task.data_blocks)
        event = CouncilSessionEvent(
            event_type="council_decision",
            council_id=self.council_id,
            task_id=task.task_id,
            model_version=self._model_versions(),
            prompt_hash=f"sha256:{prompt_hash}",
            input_hashes={
                "task": f"sha256:{task_hash}",
                **{
                    f"data_block_{index}": f"sha256:{digest}"
                    for index, digest in enumerate(data_hashes)
                },
            },
            tool_versions=task.tool_versions,
            outcome=outcome,
            reasoning=outcome.decision or outcome.stop_reason,
        )
        self.recorder.record(event)
        evidence = tuple(f"sha256:{digest}" for digest in data_hashes)
        self.blackboard.write_private(
            {"task_id": task.task_id, "council_outcome": json.loads(serialized)},
            outcome.decision or f"Council stopped: {outcome.stop_reason}",
            evidence,
        )

    def _record_rule_decision(
        self, task: CouncilTask, decision: RuleDecision, outcome: CouncilOutcome
    ) -> None:
        """Record deterministic resolution without fabricating a model invocation."""
        prompt_hash = _sha256(f"rule\n{decision.rationale}")
        task_hash = _sha256(f"{task.task_id}\n{task.objective}\n{task.scope}")
        data_hashes = tuple(_sha256(block.content) for block in task.data_blocks)
        self.recorder.record(
            CouncilSessionEvent(
                event_type="council_decision",
                council_id=self.council_id,
                task_id=task.task_id,
                model_version="deterministic-rule",
                prompt_hash=f"sha256:{prompt_hash}",
                input_hashes={
                    "task": f"sha256:{task_hash}",
                    **{
                        f"data_block_{index}": f"sha256:{digest}"
                        for index, digest in enumerate(data_hashes)
                    },
                },
                tool_versions=task.tool_versions,
                outcome=outcome,
                reasoning=decision.rationale,
            )
        )
        self.blackboard.write_private(
            {
                "task_id": task.task_id,
                "rule_decision": json.loads(outcome.model_dump_json()),
            },
            decision.rationale,
            tuple(f"sha256:{digest}" for digest in data_hashes),
        )

    def _stop_decision(
        self,
        task: CouncilTask,
        round_number: int,
        token_usage: int,
        quality_score: float,
    ) -> StopDecision | None:
        """Evaluate injectable hooks in order, preserving deterministic precedence."""
        context = StopContext(
            task=task,
            round_number=round_number,
            token_usage=token_usage,
            quality_score=quality_score,
        )
        for stop_rule in self.stop_rules:
            decision = stop_rule.evaluate(context)
            if decision is not None:
                return decision
        return None

    def _model_versions(self) -> str:
        """Represent assigned model versions compactly without dropping provenance."""
        versions = "|".join(sorted({worker.config.model for worker in self.workers.values()}))
        if len(versions) <= 300:
            return versions
        return f"multi-agent-sha256:{_sha256(versions)}"

    @staticmethod
    def _human_item(reason: str) -> HumanOpenItem:
        return HumanOpenItem(
            summary="Council work requires human review",
            reason=reason,
        )


def _sha256(value: str) -> str:
    """Hash a local prompt or input representation without retaining raw repository text."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
