"""Validated control-catalog contracts. @req REQ-002"""

from datetime import date
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.json_types import JsonValue

CheckType = Literal["automated", "semi_automated", "manual"]
Enforcement = Literal["block", "warn", "info"]
Severity = Literal["critical", "high", "medium", "low", "info"]


class Control(BaseModel):
    """A version-pinned control and its review state."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    framework: str = Field(min_length=1, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    framework_version: str = Field(min_length=1)
    source_ref: str = Field(min_length=1)
    title: str = Field(min_length=1)
    paraphrase: str = Field(min_length=1)
    sdlc_stage: str = Field(min_length=1)
    owner_council: str = Field(min_length=1)
    check_type: CheckType
    evidence_source: str = Field(min_length=1)
    severity: Severity
    enforcement: Enforcement
    params: dict[str, JsonValue] = Field(default_factory=dict)
    remediation_hint: str = Field(min_length=1)
    ai_generated: bool
    verified_by: str | None
    verified_on: date | None
    source_url: str = Field(min_length=1)

    @model_validator(mode="after")
    def requires_finding_category(self) -> Self:
        """Require an explicit policy category for every gate-mapped control."""
        if self.params.get("finding_category") not in ("secret", "sca", "other"):
            raise ValueError("params.finding_category must be secret, sca, or other")
        return self

    @field_validator("verified_by")
    @classmethod
    def verifier_is_not_an_email(cls, value: str | None) -> str | None:
        """Require a principal-style verifier identifier rather than an email."""
        if value is not None and "@" in value:
            raise ValueError("verified_by must be a human principal ID, not an email address")
        return value
