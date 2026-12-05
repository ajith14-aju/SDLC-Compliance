"""LangGraph analysis/challenge/patch loop with explicit ceilings. @req REQ-020"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from app.councils.agents import WorkerAgent
from app.councils.base import (
    BaseCouncil,
    LocalSessionRecorder,
    PrivateBlackboard,
    RuleBasedOrchestrator,
    StopRule,
)
from app.councils.contracts import AgentOutput, CouncilOutcome, CouncilTask, HumanOpenItem

if TYPE_CHECKING:
    from pydantic import BaseModel

    from app.councils.contracts import AgentPrompt
    from app.llm.gateway import LLMGateway

StopReason = Literal[
    "rule_resolved",
    "completed",
    "converged",
    "budget_exhausted",
    "round_ceiling",
]


class _GatewayStructuredLLM:
    """Adapt a gateway to the structured worker contract without bypassing its checks."""

    def __init__(self, gateway: LLMGateway) -> None:
        self._gateway = gateway

    def complete(self, prompt: AgentPrompt, output_schema: type[BaseModel]) -> object:
        return self._gateway.complete(prompt, output_schema)


class HybridGraphState(TypedDict):
    """Typed state carried between LangGraph nodes for one hybrid council run."""

    task: CouncilTask
    round_number: int
    token_usage: int
    analysis_outputs: list[AgentOutput]
    challenge_outputs: list[AgentOutput]
    patch_outputs: list[AgentOutput]
    stop_reason: StopReason | None
    human_open_items: list[HumanOpenItem]


class HybridCouncil(BaseCouncil):
    """Iterate analysis, independent challenge, and patch until quality or limits."""

    mode = "hybrid"

    def __init__(
        self,
        council_id: str,
        workers: Sequence[WorkerAgent],
        blackboard: PrivateBlackboard,
        *,
        analysis_agent_id: str,
        challenge_agent_id: str,
        rule_orchestrator: RuleBasedOrchestrator | None = None,
        recorder: LocalSessionRecorder | None = None,
        stop_rules: Sequence[StopRule] | None = None,
        llm_gateway: LLMGateway | None = None,
    ) -> None:
        if llm_gateway is not None:
            structured_llm = _GatewayStructuredLLM(llm_gateway)
            workers = tuple(WorkerAgent(worker.config, structured_llm) for worker in workers)
        super().__init__(
            council_id,
            workers,
            blackboard,
            rule_orchestrator=rule_orchestrator,
            recorder=recorder,
            stop_rules=stop_rules,
        )
        if analysis_agent_id == challenge_agent_id:
            raise ValueError("analysis and challenge roles must use different agents")
        if analysis_agent_id not in self.workers or challenge_agent_id not in self.workers:
            raise ValueError("analysis and challenge agents must be registered workers")
        self.analysis_agent_id = analysis_agent_id
        self.challenge_agent_id = challenge_agent_id
        graph = StateGraph(HybridGraphState)
        graph.add_node("analysis", self._analysis_node)
        graph.add_node("analysis_budget_gate", self._analysis_budget_gate_node)
        graph.add_node("challenge", self._challenge_node)
        graph.add_node("quality_gate", self._quality_gate_node)
        graph.add_node("patch", self._patch_node)
        graph.add_node("round_gate", self._round_gate_node)
        graph.add_edge(START, "analysis")
        graph.add_edge("analysis", "analysis_budget_gate")
        graph.add_conditional_edges(
            "analysis_budget_gate",
            self._after_analysis_budget_gate,
            {"challenge": "challenge", "finish": END},
        )
        graph.add_edge("challenge", "quality_gate")
        graph.add_conditional_edges(
            "quality_gate",
            self._after_quality_gate,
            {"patch": "patch", "finish": END},
        )
        graph.add_edge("patch", "round_gate")
        graph.add_conditional_edges(
            "round_gate",
            self._after_patch,
            {"analysis": "analysis", "finish": END},
        )
        self._graph = graph.compile()

    def _run_strategy(self, task: CouncilTask) -> CouncilOutcome:
        initial_state: HybridGraphState = {
            "task": task,
            "round_number": 1,
            "token_usage": 0,
            "analysis_outputs": [],
            "challenge_outputs": [],
            "patch_outputs": [],
            "stop_reason": None,
            "human_open_items": [],
        }
        state = self._graph.invoke(
            initial_state,
            config={"recursion_limit": task.max_rounds * 5 + 10},
        )
        stop_reason = state["stop_reason"]
        if stop_reason is None:
            raise RuntimeError("hybrid LangGraph exited without a stop reason")
        outputs: list[AgentOutput] = []
        for index, analysis in enumerate(state["analysis_outputs"]):
            outputs.append(analysis)
            if index < len(state["challenge_outputs"]):
                outputs.append(state["challenge_outputs"][index])
            if index < len(state["patch_outputs"]):
                outputs.append(state["patch_outputs"][index])
        latest_analysis = state["analysis_outputs"][-1]
        outcome = CouncilOutcome(
            council_id=self.council_id,
            mode=self.mode,
            decision=latest_analysis.recommendation if stop_reason == "converged" else None,
            decision_basis="quality_bar" if stop_reason == "converged" else "human_review",
            outputs=tuple(outputs),
            findings=tuple(finding for output in outputs for finding in output.findings),
            counter_findings=tuple(
                finding for output in outputs for finding in output.counter_findings
            ),
            tradeoffs=tuple(item for output in outputs for item in output.tradeoffs),
            rejected_alternatives=tuple(
                item for output in outputs for item in output.rejected_alternatives
            ),
            rounds_completed=len(state["challenge_outputs"]),
            token_usage=state["token_usage"],
            stop_reason=stop_reason,
            human_open_items=tuple(state["human_open_items"]),
            human_review_required=bool(state["human_open_items"]),
        )
        self._finish(task, outcome)
        return outcome

    def _analysis_node(self, state: HybridGraphState) -> dict[str, object]:
        task = state["task"]
        history = tuple(
            state["analysis_outputs"] + state["challenge_outputs"] + state["patch_outputs"]
        )
        prompt, output = self._ask(self.analysis_agent_id, task, "analysis", history)
        self._retain_output(task, prompt, output)
        return {
            "analysis_outputs": [*state["analysis_outputs"], output],
            "token_usage": state["token_usage"] + output.token_usage,
        }

    def _challenge_node(self, state: HybridGraphState) -> dict[str, object]:
        task = state["task"]
        analysis = state["analysis_outputs"][-1]
        prompt, output = self._ask(
            self.challenge_agent_id,
            task,
            "challenge",
            (analysis,),
            max(0, task.token_budget - state["token_usage"]),
        )
        self._retain_output(task, prompt, output)
        return {
            "challenge_outputs": [*state["challenge_outputs"], output],
            "token_usage": state["token_usage"] + output.token_usage,
        }

    def _analysis_budget_gate_node(self, state: HybridGraphState) -> dict[str, object]:
        if state["token_usage"] < state["task"].token_budget:
            return {}
        return {
            "stop_reason": "budget_exhausted",
            "human_open_items": [
                *state["human_open_items"],
                self._human_item("Hybrid review exhausted its budget before challenge."),
            ],
        }

    @staticmethod
    def _after_analysis_budget_gate(
        state: HybridGraphState,
    ) -> Literal["challenge", "finish"]:
        return "challenge" if state["stop_reason"] is None else "finish"

    def _quality_gate_node(self, state: HybridGraphState) -> dict[str, object]:
        task = state["task"]
        analysis = state["analysis_outputs"][-1]
        challenge = state["challenge_outputs"][-1]
        if state["token_usage"] >= task.token_budget:
            return {
                "stop_reason": "budget_exhausted",
                "human_open_items": [
                    *state["human_open_items"],
                    self._human_item("Hybrid review exhausted its token budget."),
                ],
            }
        if (
            analysis.quality_score >= task.quality_threshold
            and not challenge.shortcomings
            and not challenge.patch_requests
        ):
            return {"stop_reason": "converged"}
        stop = self._stop_decision(
            task,
            state["round_number"],
            state["token_usage"],
            analysis.quality_score,
        )
        if stop is None:
            return {}
        return {
            "stop_reason": stop.reason,
            "human_open_items": [
                *state["human_open_items"],
                self._human_item(
                    f"Hybrid review stopped before the quality bar was met ({stop.reason})."
                ),
            ],
        }

    @staticmethod
    def _after_quality_gate(state: HybridGraphState) -> Literal["patch", "finish"]:
        return "patch" if state["stop_reason"] is None else "finish"

    def _patch_node(self, state: HybridGraphState) -> dict[str, object]:
        task = state["task"]
        context = (
            state["analysis_outputs"][-1],
            state["challenge_outputs"][-1],
        )
        prompt, output = self._ask(
            self.analysis_agent_id,
            task,
            "patch",
            context,
            max(0, task.token_budget - state["token_usage"]),
        )
        self._retain_output(task, prompt, output)
        return {
            "patch_outputs": [*state["patch_outputs"], output],
            "token_usage": state["token_usage"] + output.token_usage,
        }

    def _round_gate_node(self, state: HybridGraphState) -> dict[str, object]:
        task = state["task"]
        stop = self._stop_decision(
            task,
            state["round_number"],
            state["token_usage"],
            state["analysis_outputs"][-1].quality_score,
        )
        if stop is not None:
            return {
                "stop_reason": stop.reason,
                "human_open_items": [
                    *state["human_open_items"],
                    self._human_item(f"Hybrid review stopped before convergence ({stop.reason})."),
                ],
            }
        return {"round_number": state["round_number"] + 1}

    @staticmethod
    def _after_patch(state: HybridGraphState) -> Literal["analysis", "finish"]:
        return "analysis" if state["stop_reason"] is None else "finish"
