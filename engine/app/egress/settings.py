"""Mode-aware gate failure behavior from the deployment authority matrix. @req REQ-022"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

DeploymentMode = Literal["local", "ci", "model_a", "model_b"]
FailureMode = Literal["fail_open", "fail_closed"]
GateName = Literal[
    "availability",
    "classification",
    "egress",
    "redaction",
    "zero_retention_terms",
    "audit_log",
    "response_schema",
    "response_integrity",
]
GateOutcome = Literal["info", "warn", "block"]

_SECURITY_GATES = frozenset(
    {
        "classification",
        "egress",
        "redaction",
        "zero_retention_terms",
        "audit_log",
        "response_schema",
        "response_integrity",
    }
)


class GateFailureSettings(BaseModel):
    """Failure behavior for one named gate in one deployment mode."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: DeploymentMode
    gate_modes: dict[GateName, FailureMode] = Field(default_factory=dict)

    @model_validator(mode="after")
    def security_gates_fail_closed(self) -> GateFailureSettings:
        """Disallow fail-open configuration for privacy, integrity, or audit controls."""
        unsafe = sorted(
            gate
            for gate, behavior in self.gate_modes.items()
            if gate in _SECURITY_GATES and behavior != "fail_closed"
        )
        if unsafe:
            raise ValueError(f"security gates must fail closed: {', '.join(unsafe)}")
        return self

    def on_failure(
        self,
        gate: GateName,
        *,
        outcome: GateOutcome,
        advisory_only: bool,
    ) -> Literal["block", "continue_advisory"]:
        """Resolve failure action without weakening authoritative or security gates."""
        behavior = self.gate_modes.get(gate, "fail_closed")
        if behavior == "fail_open" and gate == "availability" and advisory_only:
            if outcome in ("info", "warn"):
                return "continue_advisory"
        return "block"
