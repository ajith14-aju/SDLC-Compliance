"""Equal-agent parallel analysis, critique, and evidence-aware voting. @req REQ-020"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from app.councils.base import BaseCouncil
from app.councils.contracts import (
    AgentOutput,
    AgentPrompt,
    CitedStatement,
    CouncilOutcome,
    CouncilStopReason,
    CouncilTask,
    DecisionBasis,
    HumanOpenItem,
    RejectedAlternative,
    TradeOff,
)


class CollaborativeCouncil(BaseCouncil):
    """Run equal workers in parallel, critique contributions, then vote."""

    mode = "collaborative"

    def _run_strategy(self, task: CouncilTask) -> CouncilOutcome:
        if len(self.workers) < 2:
            raise ValueError("collaborative councils require at least two equal agents")
        agent_ids = tuple(self.workers)
        contributions = self._fanout(agent_ids, task, "analysis")
        for prompt, output in contributions:
            self._retain_output(task, prompt, output)
        contribution_outputs = tuple(output for _, output in contributions)
        token_usage = sum(output.token_usage for output in contribution_outputs)

        if token_usage >= task.token_budget:
            outcome = CouncilOutcome(
                council_id=self.council_id,
                mode=self.mode,
                outputs=contribution_outputs,
                findings=_findings(contribution_outputs),
                counter_findings=_counter_findings(contribution_outputs),
                tradeoffs=_tradeoffs(contribution_outputs),
                rejected_alternatives=_alternatives(contribution_outputs),
                rounds_completed=1,
                token_usage=token_usage,
                stop_reason="budget_exhausted",
                human_open_items=(self._human_item("Council token budget was exhausted."),),
                human_review_required=True,
            )
            self._finish(task, outcome)
            return outcome

        critiques = self._fanout(agent_ids, task, "critique", contribution_outputs)
        for prompt, output in critiques:
            self._retain_output(task, prompt, output)
        critique_outputs = tuple(output for _, output in critiques)
        outputs = contribution_outputs + critique_outputs
        token_usage += sum(output.token_usage for output in critique_outputs)

        votes = Counter(
            output.recommendation
            for output in contribution_outputs
            if output.recommendation is not None
        )
        selected, basis, tie, decision_evidence = self._select(task, votes)
        dissenting = tuple(
            output.agent_id
            for output in contribution_outputs
            if output.recommendation is not None and output.recommendation != selected
        )
        rejected = list(_alternatives(outputs))
        if selected is not None:
            for output in contribution_outputs:
                alternative = output.recommendation
                if alternative is not None and alternative != selected:
                    rejected.append(
                        RejectedAlternative(
                            option=alternative,
                            reason=(
                                f"Not selected; {votes[selected]} vote(s) supported another option."
                            ),
                            proposed_by=output.agent_id,
                        )
                    )

        human_required = tie or selected is None or token_usage >= task.token_budget
        stop_reason: CouncilStopReason = (
            "budget_exhausted" if token_usage >= task.token_budget else "completed"
        )
        open_items: tuple[HumanOpenItem, ...] = (
            (self._human_item("Vote was tied or no supported recommendation was available."),)
            if tie or selected is None
            else ()
        )
        if token_usage >= task.token_budget:
            open_items += (self._human_item("Council token budget was exhausted."),)
        outcome = CouncilOutcome(
            council_id=self.council_id,
            mode=self.mode,
            decision=selected,
            decision_basis="human_review" if human_required and selected is None else basis,
            decision_evidence=decision_evidence,
            outputs=outputs,
            findings=_findings(outputs),
            counter_findings=_counter_findings(outputs),
            tradeoffs=_tradeoffs(outputs),
            rejected_alternatives=_unique_alternatives(rejected),
            critiques=tuple(
                critique for output in critique_outputs for critique in output.critiques
            ),
            votes=dict(sorted(votes.items())),
            dissenting_agents=dissenting,
            rounds_completed=1,
            token_usage=token_usage,
            stop_reason=stop_reason,
            human_open_items=open_items,
            human_review_required=human_required,
        )
        self._finish(task, outcome)
        return outcome

    def _fanout(
        self,
        agent_ids: tuple[str, ...],
        task: CouncilTask,
        phase: str,
        context: tuple[AgentOutput, ...] = (),
    ) -> tuple[tuple[AgentPrompt, AgentOutput], ...]:
        """Call peers concurrently while retaining deterministic result ordering."""
        with ThreadPoolExecutor(max_workers=len(agent_ids)) as executor:
            results = tuple(
                executor.map(
                    lambda agent_id: self._ask(agent_id, task, phase, context),
                    agent_ids,
                )
            )
        return results

    @staticmethod
    def _select(
        task: CouncilTask, votes: Counter[str]
    ) -> tuple[str | None, DecisionBasis, bool, tuple[str, ...]]:
        """Prefer trusted tool facts to votes for factual questions."""
        if task.question_type == "factual":
            answer_facts = [
                evidence for evidence in task.tool_evidence if evidence.fact_key == "answer"
            ]
            factual_values = {evidence.value for evidence in answer_facts}
            if len(factual_values) == 1:
                return (
                    next(iter(factual_values)),
                    "tool_evidence",
                    False,
                    tuple(evidence.result_ref for evidence in answer_facts),
                )
            if len(factual_values) > 1:
                return (
                    None,
                    "human_review",
                    True,
                    tuple(evidence.result_ref for evidence in answer_facts),
                )
        if not votes:
            return None, "human_review", True, ()
        highest = max(votes.values())
        winners = [option for option, count in votes.items() if count == highest]
        if len(winners) != 1:
            return None, "human_review", True, ()
        return winners[0], "majority_vote", False, ()


def _findings(outputs: tuple[AgentOutput, ...]) -> tuple[CitedStatement, ...]:
    return tuple(finding for output in outputs for finding in output.findings)


def _counter_findings(outputs: tuple[AgentOutput, ...]) -> tuple[CitedStatement, ...]:
    return tuple(item for output in outputs for item in output.counter_findings)


def _tradeoffs(outputs: tuple[AgentOutput, ...]) -> tuple[TradeOff, ...]:
    return tuple(item for output in outputs for item in output.tradeoffs)


def _alternatives(outputs: tuple[AgentOutput, ...]) -> tuple[RejectedAlternative, ...]:
    return tuple(item for output in outputs for item in output.rejected_alternatives)


def _unique_alternatives(
    alternatives: list[RejectedAlternative],
) -> tuple[RejectedAlternative, ...]:
    unique: dict[tuple[str, str, str], RejectedAlternative] = {}
    for alternative in alternatives:
        key = (alternative.option, alternative.reason, alternative.proposed_by)
        unique[key] = alternative
    return tuple(unique.values())
