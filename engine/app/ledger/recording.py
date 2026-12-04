"""Two-tier council recording and decision reproducibility contracts. @req REQ-025"""

from __future__ import annotations

import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.json_types import JsonObject
from app.ledger.hashchain import LedgerSink

_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")


class DecisionProvenance(BaseModel):
    """Reproducibility metadata required for every council decision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_version: str = Field(min_length=1, max_length=300)
    prompt_hash: str
    tool_versions: dict[str, str] = Field(min_length=1)
    input_hashes: dict[str, str] = Field(min_length=1)

    @field_validator("prompt_hash")
    @classmethod
    def validate_prompt_hash(cls, value: str) -> str:
        """Require the prompt digest to use the catalogued SHA-256 form."""
        if not _SHA256.fullmatch(value):
            raise ValueError("prompt_hash must be sha256:<64 lowercase hex characters>")
        return value

    @field_validator("tool_versions")
    @classmethod
    def validate_tool_versions(cls, value: dict[str, str]) -> dict[str, str]:
        """Require explicit versions for all tools used in the decision."""
        if any(not name.strip() or not version.strip() for name, version in value.items()):
            raise ValueError("tool names and versions must be non-empty")
        return value

    @field_validator("input_hashes")
    @classmethod
    def validate_input_hashes(cls, value: dict[str, str]) -> dict[str, str]:
        """Require a SHA-256 digest for every reproducibility input."""
        if any(not name.strip() or not _SHA256.fullmatch(digest) for name, digest in value.items()):
            raise ValueError("input hashes must use sha256:<64 lowercase hex characters>")
        return value


class CouncilRecorder:
    """Low-level per-council recorder for actions, debate, and decisions."""

    def __init__(self, ledger: LedgerSink, council_id: str, actor_id: str) -> None:
        if not council_id.strip() or not actor_id.strip():
            raise ValueError("council and actor identifiers must be non-empty")
        self._ledger = ledger
        self._council_id = council_id
        self._actor_id = actor_id

    def record_action(
        self,
        action: str,
        details: JsonObject,
        reasoning: str,
        timestamp: str,
    ) -> str:
        """Record one detailed agent action with its rationale."""
        if not action.strip() or not reasoning.strip():
            raise ValueError("action and reasoning must be non-empty")
        return self._ledger.append(
            "council_action",
            {"council_id": self._council_id, "action": action, "details": details},
            timestamp,
            actor=self._actor_id,
            reasoning=reasoning,
        )

    def record_decision(
        self,
        decision: str,
        details: JsonObject,
        reasoning: str,
        provenance: DecisionProvenance,
        timestamp: str,
    ) -> str:
        """Record a detailed council decision with validated reproducibility metadata."""
        if not decision.strip() or not reasoning.strip():
            raise ValueError("decision and reasoning must be non-empty")
        return self._ledger.append(
            "council_decision",
            {
                "council_id": self._council_id,
                "decision": decision,
                "details": details,
                "provenance": provenance.model_dump(),
            },
            timestamp,
            actor=self._actor_id,
            reasoning=reasoning,
        )


class HighLevelRecorder:
    """System-level recorder for final decisions and consolidated reasoning only."""

    def __init__(self, ledger: LedgerSink) -> None:
        self._ledger = ledger

    def record_final_decision(
        self,
        run_id: str,
        actor_id: str,
        decision: str,
        consolidated_reasoning: str,
        provenance: DecisionProvenance,
        timestamp: str,
    ) -> str:
        """Record the final result without duplicating council debate details."""
        if not run_id.strip() or not actor_id.strip() or not decision.strip():
            raise ValueError("run, actor, and decision identifiers must be non-empty")
        if not consolidated_reasoning.strip():
            raise ValueError("consolidated reasoning must be non-empty")
        return self._ledger.append(
            "final_decision",
            {
                "run_id": run_id,
                "decision": decision,
                "provenance": provenance.model_dump(),
            },
            timestamp,
            actor=actor_id,
            reasoning=consolidated_reasoning,
        )
