"""Blue-team production and red-team challenge interaction strategy. @req REQ-020"""

from __future__ import annotations

from collections.abc import Sequence

from app.councils.agents import WorkerAgent
from app.councils.base import (
    BaseCouncil,
    LocalSessionRecorder,
    PrivateBlackboard,
    RuleBasedOrchestrator,
    StopRule,
)
from app.councils.contracts import (
    AgentOutput,
    CouncilOutcome,
    CouncilStopReason,
    CouncilTask,
    HumanOpenItem,
)


class CompetitiveCouncil(BaseCouncil):
    """Run a scoped producer/challenger loop and retain both sides' evidence."""

    mode = "competitive"

    def __init__(
        self,
        council_id: str,
        workers: Sequence[WorkerAgent],
        blackboard: PrivateBlackboard,
        *,
        blue_agent_id: str,
        red_agent_id: str,
        rule_orchestrator: RuleBasedOrchestrator | None = None,
        recorder: LocalSessionRecorder | None = None,
        stop_rules: Sequence[StopRule] | None = None,
    ) -> None:
        super().__init__(
            council_id,
            workers,
            blackboard,
            rule_orchestrator=rule_orchestrator,
            recorder=recorder,
            stop_rules=stop_rules,
        )
        if blue_agent_id == red_agent_id:
            raise ValueError("blue and red teams must use different agents")
        if blue_agent_id not in self.workers or red_agent_id not in self.workers:
            raise ValueError("both blue and red team agents must be registered workers")
        self.blue_agent_id = blue_agent_id
        self.red_agent_id = red_agent_id

    def _run_strategy(self, task: CouncilTask) -> CouncilOutcome:
        outputs: list[AgentOutput] = []
        prior_counter_findings: frozenset[str] = frozenset()
        token_usage = 0
        stop_reason: CouncilStopReason = "completed"
        human_open_items: tuple[HumanOpenItem, ...] = ()

        for round_number in range(1, task.max_rounds + 1):
            context = tuple(outputs)
            blue_prompt, blue_output = self._ask(self.blue_agent_id, task, "produce", context)
            self._retain_output(task, blue_prompt, blue_output)
            outputs.append(blue_output)
            token_usage += blue_output.token_usage

            stop = self._stop_decision(task, round_number, token_usage, 0)
            if stop is not None and stop.reason == "budget_exhausted":
                stop_reason = "budget_exhausted"
                human_open_items = (self._human_item("Council token budget was exhausted."),)
                break

            red_prompt, red_output = self._ask(
                self.red_agent_id,
                task,
                "challenge",
                tuple(outputs),
                max(0, task.token_budget - token_usage),
            )
            self._retain_output(task, red_prompt, red_output)
            outputs.append(red_output)
            token_usage += red_output.token_usage

            stop = self._stop_decision(task, round_number, token_usage, 0)
            if stop is not None and stop.reason == "budget_exhausted":
                stop_reason = "budget_exhausted"
                human_open_items = (self._human_item("Council token budget was exhausted."),)
                break

            current_counter_findings = frozenset(
                finding.statement for finding in red_output.counter_findings
            )
            if task.stop_condition == "one_round":
                stop_reason = "completed"
                break
            if task.stop_condition == "no_new_challenges" and current_counter_findings.issubset(
                prior_counter_findings
            ):
                stop_reason = "completed"
                break
            prior_counter_findings = current_counter_findings
            stop = self._stop_decision(task, round_number, token_usage, 0)
            if stop is not None:
                stop_reason = stop.reason
                human_open_items = (
                    self._human_item(
                        f"Competitive review reached its configured stop condition ({stop.reason})."
                    ),
                )
                break

        all_outputs = tuple(outputs)
        red_findings = tuple(
            finding for output in all_outputs for finding in output.counter_findings
        )
        if red_findings and not human_open_items:
            human_open_items = (
                self._human_item(
                    "Red-team counter-findings require an accountable reviewer to resolve."
                ),
            )
        blue_recommendations = [
            output.recommendation
            for output in all_outputs
            if output.agent_id == self.blue_agent_id and output.recommendation is not None
        ]
        outcome = CouncilOutcome(
            council_id=self.council_id,
            mode=self.mode,
            decision=blue_recommendations[-1] if blue_recommendations else None,
            decision_basis="challenger_review",
            outputs=all_outputs,
            findings=tuple(finding for output in all_outputs for finding in output.findings),
            counter_findings=red_findings,
            tradeoffs=tuple(item for output in all_outputs for item in output.tradeoffs),
            rejected_alternatives=tuple(
                item for output in all_outputs for item in output.rejected_alternatives
            ),
            rounds_completed=sum(output.agent_id == self.red_agent_id for output in all_outputs),
            token_usage=token_usage,
            stop_reason=stop_reason,
            human_open_items=human_open_items,
            human_review_required=bool(human_open_items),
        )
        self._finish(task, outcome)
        return outcome
