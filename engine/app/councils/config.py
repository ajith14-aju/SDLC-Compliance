"""Validated YAML configuration for council and agent diversity. @req REQ-020"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    from app.councils.agents import StructuredLLM, WorkerAgent


class WorkerConfig(BaseModel):
    """Independent model and prompt assignment for one worker agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=200)
    role: str = Field(min_length=1, max_length=500)
    model: str = Field(min_length=1, max_length=300)
    prompt_variant: str = Field(min_length=1, max_length=4000)


class CouncilConfig(BaseModel):
    """Configured agents for one named council."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    council_id: str = Field(min_length=1, max_length=200)
    workers: tuple[WorkerConfig, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def require_unique_agent_ids(self) -> CouncilConfig:
        """Reject ambiguous agent IDs within one private council namespace."""
        ids = [worker.agent_id for worker in self.workers]
        if len(set(ids)) != len(ids):
            raise ValueError("agent IDs must be unique within a council")
        return self

    def build_workers(self, llm: StructuredLLM) -> tuple[WorkerAgent, ...]:
        """Create configured workers using the supplied structured LLM client."""
        from app.councils.agents import WorkerAgent

        return tuple(WorkerAgent(worker, llm) for worker in self.workers)


class CouncilRegistry(BaseModel):
    """Collection of council configurations loaded from YAML."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    councils: dict[str, CouncilConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_council_keys(self) -> CouncilRegistry:
        """Ensure YAML map keys cannot silently select a different council."""
        if any(key != config.council_id for key, config in self.councils.items()):
            raise ValueError("council mapping keys must match council_id")
        return self

    @classmethod
    def from_yaml(cls, path: Path) -> CouncilRegistry:
        """Load and validate council assignments from a local YAML file."""
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("council YAML must contain a mapping")
        return cls.model_validate(value)
