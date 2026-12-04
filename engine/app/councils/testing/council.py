"""One advisory council with isolated testing and security agent groups."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.councils.agents import WorkerAgent
from app.councils.base import PrivateBlackboard
from app.councils.competitive import CompetitiveCouncil
from app.councils.config import CouncilConfig
from app.councils.contracts import CitedStatement, CouncilOutcome, CouncilTask, UntrustedDataBlock


class TestingSecurityReview(BaseModel):
    """Validated outcomes from distinct testing and security competitive teams."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    testing_team: CouncilOutcome
    security_team: CouncilOutcome
    validated_security_challenges: tuple[CitedStatement, ...]
    unverified_security_challenge_count: int = Field(ge=0)
    authority: Literal["advisory"] = "advisory"


class TestingSecurityCouncil:
    """Run test authors/challengers, then security reviewers against the test set."""

    _agent_ids = frozenset({"testing-blue", "testing-red", "security-blue", "security-red"})

    def __init__(
        self,
        *,
        testing_team: CompetitiveCouncil,
        security_team: CompetitiveCouncil,
    ) -> None:
        testing_agents = set(testing_team.workers)
        security_agents = set(security_team.workers)
        if testing_agents & security_agents:
            raise ValueError("testing and security groups must use distinct agent identities")
        if testing_team.council_id == security_team.council_id:
            raise ValueError("testing and security groups require separate blackboard namespaces")
        self._testing_team = testing_team
        self._security_team = security_team

    @classmethod
    def from_workers(
        cls,
        *,
        config: CouncilConfig,
        workers: Sequence[WorkerAgent],
        blackboard_factory: Callable[[str], PrivateBlackboard],
    ) -> TestingSecurityCouncil:
        """Build isolated agent groups from the testing-security council configuration."""
        configured_ids = {worker.agent_id for worker in config.workers}
        supplied = {worker.config.agent_id: worker for worker in workers}
        if configured_ids != cls._agent_ids or set(supplied) != cls._agent_ids:
            raise ValueError(
                "testing-security config must define testing-blue, testing-red, "
                "security-blue, and security-red workers"
            )
        testing_agents = (supplied["testing-blue"], supplied["testing-red"])
        security_agents = (supplied["security-blue"], supplied["security-red"])
        testing_council_id = f"{config.council_id}-testing"
        security_council_id = f"{config.council_id}-security"
        return cls(
            testing_team=CompetitiveCouncil(
                testing_council_id,
                testing_agents,
                blackboard_factory(testing_council_id),
                blue_agent_id="testing-blue",
                red_agent_id="testing-red",
            ),
            security_team=CompetitiveCouncil(
                security_council_id,
                security_agents,
                blackboard_factory(security_council_id),
                blue_agent_id="security-blue",
                red_agent_id="security-red",
            ),
        )

    def review(
        self,
        *,
        testing_task: CouncilTask,
        security_task: CouncilTask,
    ) -> TestingSecurityReview:
        """Run both groups sequentially and validate red-team citations to supplied evidence."""
        testing_outcome = self._testing_team.run(testing_task)
        test_output_ref = f"council-output:{testing_task.task_id}"
        test_output = json.dumps(
            testing_outcome.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        security_review_task = security_task.model_copy(
            update={
                "data_blocks": (
                    *security_task.data_blocks,
                    *testing_task.data_blocks,
                    UntrustedDataBlock(source_ref=test_output_ref, content=test_output),
                )
            }
        )
        security_outcome = self._security_team.run(security_review_task)

        test_evidence_refs = {block.source_ref for block in testing_task.data_blocks}
        test_evidence_refs.update(item.result_ref for item in testing_task.tool_evidence)
        test_evidence_refs.add(test_output_ref)
        all_evidence_refs = test_evidence_refs | {
            block.source_ref for block in security_task.data_blocks
        }
        all_evidence_refs.update(item.result_ref for item in security_task.tool_evidence)
        validated: list[CitedStatement] = []
        unverified_count = 0
        retained_outputs = []
        for output in security_outcome.outputs:
            if output.agent_id != self._security_team.red_agent_id:
                retained_outputs.append(output)
                continue
            retained_challenges: list[CitedStatement] = []
            for challenge in output.counter_findings:
                references = {citation.reference for citation in challenge.citations}
                if references <= all_evidence_refs and references & test_evidence_refs:
                    validated.append(challenge)
                    retained_challenges.append(challenge)
                else:
                    unverified_count += 1
            retained_outputs.append(
                output.model_copy(update={"counter_findings": tuple(retained_challenges)})
            )
        validated_security_outcome = security_outcome.model_copy(
            update={
                "outputs": tuple(retained_outputs),
                "counter_findings": tuple(
                    challenge
                    for output in retained_outputs
                    for challenge in output.counter_findings
                ),
            }
        )
        return TestingSecurityReview(
            testing_team=testing_outcome,
            security_team=validated_security_outcome,
            validated_security_challenges=tuple(validated),
            unverified_security_challenge_count=unverified_count,
        )
