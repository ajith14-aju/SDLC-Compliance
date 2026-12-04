"""Strict, source-free finding projections for uncontrolled agents. @req REQ-023"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.json_types import JsonValue, validate_json_value

Severity = Literal["critical", "high", "medium", "low", "info"]
GateStatus = Literal["pass", "fail", "unavailable"]


class MinimalFinding(BaseModel):
    """Only fields approved for a default third-party agent response."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    severity: Severity
    file_line: str = Field(min_length=1, max_length=1200)
    explanation: str = Field(min_length=1, max_length=1000)
    gate_status: GateStatus


def build_minimal_payload(findings: tuple[MinimalFinding, ...]) -> JsonValue:
    """Project findings to the allowlisted fields, never carrying source or evidence."""
    return validate_json_value(
        {"findings": [finding.model_dump(mode="json") for finding in findings]}
    )
