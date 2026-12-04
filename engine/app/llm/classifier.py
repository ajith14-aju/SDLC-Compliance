"""Classifier context for per-agent model routing. @req REQ-023"""

from __future__ import annotations

import json

from pydantic import BaseModel, ConfigDict, Field

from app.councils.contracts import AgentPrompt
from app.egress.classify import (
    ClassificationDecision,
    DataClassifier,
    RepositoryLabel,
)
from app.egress.minimal_payload import MinimalFinding


class AgentEgressContext(BaseModel):
    """Workspace policy and explicitly opt-in material for one model request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str | None = Field(default=None, min_length=1, max_length=200)
    repository_label: RepositoryLabel = "unsure"
    paths: tuple[str, ...] = ()
    findings: tuple[MinimalFinding, ...] = ()
    source_snippet: str | None = Field(default=None, max_length=100_000)
    workspace_snippets_opt_in: bool = False
    zero_retention_terms_verified: bool = False


def classify_agent_prompt(
    prompt: AgentPrompt,
    context: AgentEgressContext,
    classifier: DataClassifier,
) -> ClassificationDecision:
    """Classify serialized prompt data together with the selected source slice."""
    data = prompt.model_dump(mode="json")
    serialized = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    return classifier.classify(
        serialized + (context.source_snippet or ""),
        repository_label=context.repository_label,
        paths=context.paths,
    )
