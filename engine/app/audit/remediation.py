"""Owned, severity-based audit remediation timelines. @req REQ-029"""

from __future__ import annotations

from datetime import date, timedelta
from typing import Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

RemediationSeverity = Literal["critical", "high", "medium", "low"]
RemediationTimeline = Literal["on_track", "due_today", "overdue"]
_SLA_DAYS: dict[RemediationSeverity, int] = {
    "critical": 1,
    "high": 7,
    "medium": 30,
    "low": 90,
}


class RemediationRequest(BaseModel):
    """Evidence-backed finding with an accountable human owner."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    summary: str = Field(min_length=1, max_length=2000)
    severity: RemediationSeverity
    owner_principal_id: str = Field(min_length=1, max_length=500)
    opened_on: date
    evidence_refs: tuple[str, ...] = Field(min_length=1)

    @field_validator("owner_principal_id")
    @classmethod
    def requires_principal_id_not_email(cls, value: str) -> str:
        if "@" in value:
            raise ValueError("remediation owner must be identified by principal ID, not email")
        return value


class RemediationOwnerVerifier(Protocol):
    """Trusted identity lookup used to validate accountable human owners."""

    def is_verified_human(self, principal_id: str) -> bool:
        """Return whether the principal resolves to an active verified human."""


class RemediationItem(BaseModel):
    """Owner, severity SLA, target date, and current timeline state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    remediation_id: str
    finding_id: str
    control_id: str
    summary: str
    severity: RemediationSeverity
    owner_principal_id: str
    opened_on: date
    sla_days: int = Field(ge=1)
    due_on: date
    timeline_status: RemediationTimeline
    evidence_refs: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validates_sla_and_due_date(self) -> Self:
        if self.sla_days != _SLA_DAYS[self.severity]:
            raise ValueError("remediation SLA must match the configured severity timeline")
        if self.due_on != self.opened_on + timedelta(days=self.sla_days):
            raise ValueError("remediation due date must match its severity SLA")
        return self


class RemediationPlan(BaseModel):
    """Date-stamped remediation queue with unique, accountable items."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    as_of: date
    items: tuple[RemediationItem, ...]

    @model_validator(mode="after")
    def requires_unique_finding_items(self) -> Self:
        if len({item.finding_id for item in self.items}) != len(self.items):
            raise ValueError("remediation plan must not duplicate finding IDs")
        return self


def plan_remediations(
    requests: tuple[RemediationRequest, ...],
    *,
    as_of: date,
    owner_verifier: RemediationOwnerVerifier,
) -> RemediationPlan:
    """Create deterministic owner-verified deadlines; never invent an owner."""
    if len({request.finding_id for request in requests}) != len(requests):
        raise ValueError("remediation requests must have unique finding IDs")
    items: list[RemediationItem] = []
    for request in requests:
        if request.opened_on > as_of:
            raise ValueError(f"finding {request.finding_id!r} opens after the plan date")
        if not owner_verifier.is_verified_human(request.owner_principal_id):
            raise ValueError(
                f"remediation owner {request.owner_principal_id!r} is not a verified human"
            )
        sla_days = _SLA_DAYS[request.severity]
        due_on = request.opened_on + timedelta(days=sla_days)
        timeline_status: RemediationTimeline
        if as_of > due_on:
            timeline_status = "overdue"
        elif as_of == due_on:
            timeline_status = "due_today"
        else:
            timeline_status = "on_track"
        items.append(
            RemediationItem(
                remediation_id=f"REMED-{request.finding_id}",
                finding_id=request.finding_id,
                control_id=request.control_id,
                summary=request.summary,
                severity=request.severity,
                owner_principal_id=request.owner_principal_id,
                opened_on=request.opened_on,
                sla_days=sla_days,
                due_on=due_on,
                timeline_status=timeline_status,
                evidence_refs=request.evidence_refs,
            )
        )
    return RemediationPlan(as_of=as_of, items=tuple(items))
