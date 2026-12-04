"""Configurable debate and resource limits. @req REQ-020"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.orchestrator.contracts import Severity


def _default_severity_rounds() -> dict[Severity, int]:
    """Return default round limits for non-critical severity bands."""
    return {"low": 2, "medium": 3, "high": 5}


class OrchestrationLimits(BaseModel):
    """Run limits loaded from orchestration.yaml or supplied by tests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    severity_rounds: dict[Severity, int] = Field(default_factory=_default_severity_rounds)
    hard_ceiling: int = Field(default=8, ge=1)
    token_budget: int = Field(default=50_000, ge=1)
    time_budget_seconds: float = Field(default=300, gt=0)
    max_retries: int = Field(default=3, ge=0)
    retry_backoff_seconds: float = Field(default=1, ge=0)

    @model_validator(mode="after")
    def validate_severity_limits(self) -> OrchestrationLimits:
        """Require a positive round count for each non-critical severity."""
        required = {"low", "medium", "high"}
        if set(self.severity_rounds) != required:
            raise ValueError("severity_rounds must configure low, medium, and high")
        if any(rounds < 1 for rounds in self.severity_rounds.values()):
            raise ValueError("severity round limits must be positive")
        return self

    @classmethod
    def from_yaml(cls, path: Path) -> OrchestrationLimits:
        """Parse and validate resource limits from the orchestration config."""
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("orchestration YAML must contain a mapping")
        return cls.model_validate({key: data[key] for key in cls.model_fields if key in data})

    def max_rounds(self, severity: Severity) -> int:
        """Return the configured severity limit, capped by the hard ceiling."""
        if severity == "critical":
            return self.hard_ceiling
        if severity == "info":
            severity = "low"
        try:
            configured = self.severity_rounds[severity]
        except KeyError as error:
            raise ValueError(f"round limit missing for severity {severity}") from error
        return min(configured, self.hard_ceiling)

    def backoff(self, attempt: int) -> float:
        """Calculate deterministic exponential retry delay."""
        if attempt < 1:
            raise ValueError("retry attempt must be positive")
        return float(self.retry_backoff_seconds * (2 ** (attempt - 1)))
