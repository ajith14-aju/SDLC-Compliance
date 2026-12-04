"""Deterministic risk-based audit scoping. @req REQ-029"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import date
from typing import Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

RiskArea = Literal[
    "access",
    "availability",
    "change_management",
    "data_protection",
    "release",
    "security",
]
RiskTier = Literal["low", "moderate", "high"]
AuditDepth = Literal["standard_sample", "targeted_sample", "full_review"]
ControlStatus = Literal["pass", "fail", "unavailable"]


class AuditControlSummary(Protocol):
    """Common control fields needed for deterministic audit scoping."""

    @property
    def control_id(self) -> str: ...

    @property
    def status(self) -> ControlStatus: ...


class AuditRisk(BaseModel):
    """Evidence-backed inherent risk input and related control references."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    risk_id: str = Field(min_length=1, max_length=100)
    area: RiskArea
    description: str = Field(min_length=1, max_length=2000)
    likelihood: int = Field(ge=1, le=5)
    impact: int = Field(ge=1, le=5)
    prior_findings: int = Field(default=0, ge=0)
    recent_changes: int = Field(default=0, ge=0)
    evidence_gaps: int = Field(default=0, ge=0)
    related_control_ids: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def requires_unique_control_references(self) -> Self:
        if len(set(self.related_control_ids)) != len(self.related_control_ids):
            raise ValueError("related control IDs must be unique")
        return self

    @field_validator("related_control_ids")
    @classmethod
    def requires_catalog_control_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(re.fullmatch(r"CTRL-[A-Z0-9]+-[0-9]{3}", value) is None for value in values):
            raise ValueError("related control IDs must use the control catalog namespace")
        return values


class AuditScopeItem(BaseModel):
    """Risk score, audit depth, and deterministic rationale for one area."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_id: str
    area: RiskArea
    description: str
    risk_score: int = Field(ge=0, le=100)
    tier: RiskTier
    audit_depth: AuditDepth
    related_control_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    rationale: tuple[str, ...] = Field(min_length=1)


class AuditScope(BaseModel):
    """Comparable audit plan ordered by deterministic risk score."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    as_of: date
    items: tuple[AuditScopeItem, ...]

    @model_validator(mode="after")
    def validates_risk_order(self) -> Self:
        scores = [item.risk_score for item in self.items]
        if scores != sorted(scores, reverse=True):
            raise ValueError("audit scope must be ordered from highest to lowest risk")
        return self


def calculate_audit_scope(
    risks: tuple[AuditRisk, ...],
    controls: tuple[AuditControlSummary, ...],
    *,
    as_of: date,
) -> AuditScope:
    """Score risks and set audit depth using fixed, documented weights."""
    control_status: dict[str, ControlStatus] = {
        control.control_id: control.status for control in controls
    }
    if len(control_status) != len(controls):
        raise ValueError("audit scope control results must have unique control IDs")
    if len({risk.risk_id for risk in risks}) != len(risks):
        raise ValueError("audit risk IDs must be unique")

    items = [_score_risk(risk, control_status) for risk in risks]
    items.sort(key=lambda item: (-item.risk_score, item.risk_id))
    return AuditScope(as_of=as_of, items=tuple(items))


def _score_risk(
    risk: AuditRisk,
    control_status: Mapping[str, ControlStatus],
) -> AuditScopeItem:
    score = risk.likelihood * risk.impact * 4
    rationale = [f"inherent risk: likelihood {risk.likelihood} x impact {risk.impact}"]
    if risk.prior_findings:
        increase = min(20, risk.prior_findings * 5)
        score += increase
        rationale.append(f"prior findings add {increase} points")
    if risk.recent_changes:
        increase = min(10, risk.recent_changes * 2)
        score += increase
        rationale.append(f"recent changes add {increase} points")
    if risk.evidence_gaps:
        increase = min(15, risk.evidence_gaps * 5)
        score += increase
        rationale.append(f"evidence gaps add {increase} points")

    linked_statuses = [control_status.get(control_id) for control_id in risk.related_control_ids]
    failed_controls = sum(status == "fail" for status in linked_statuses)
    unavailable_controls = sum(
        status is None or status == "unavailable" for status in linked_statuses
    )
    if failed_controls:
        increase = min(20, failed_controls * 10)
        score += increase
        rationale.append(f"failed linked controls add {increase} points")
    if unavailable_controls:
        increase = min(15, unavailable_controls * 5)
        score += increase
        rationale.append(f"unavailable linked controls add {increase} points")

    score = min(100, score)
    if score >= 60:
        tier: RiskTier = "high"
        depth: AuditDepth = "full_review"
    elif score >= 30:
        tier = "moderate"
        depth = "targeted_sample"
    else:
        tier = "low"
        depth = "standard_sample"
    return AuditScopeItem(
        risk_id=risk.risk_id,
        area=risk.area,
        description=risk.description,
        risk_score=score,
        tier=tier,
        audit_depth=depth,
        related_control_ids=risk.related_control_ids,
        evidence_refs=risk.evidence_refs,
        rationale=tuple(rationale),
    )
