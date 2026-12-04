"""Validated-write protocol for council reports and ledger evidence."""

from __future__ import annotations

import re
from collections.abc import Sequence
from threading import RLock
from typing import TYPE_CHECKING, Any

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.councils.requirements.analysis import is_measurable_acceptance_criterion
from app.memory.repository import CouncilPrincipal, Version

if TYPE_CHECKING:
    from app.memory.central_update_agent import CentralMemoryUpdateAgent


class CouncilProposal(BaseModel):
    """Untrusted proposal submitted by a council for central review."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    what: dict[str, Any]
    why: str = Field(min_length=1, max_length=2000)
    evidence: tuple[str, ...] = Field(min_length=1)

    @field_validator("evidence")
    @classmethod
    def validate_evidence(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require one or more non-empty evidence references."""
        if any(not item.strip() for item in value):
            raise ValueError("evidence references must not be empty")
        return value

    @field_validator("what")
    @classmethod
    def validate_json_object(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Reject payload values that are not RFC 8785-compatible JSON."""
        rfc8785.dumps(value)
        return value


class ValidatedProposal(BaseModel):
    """Proposal that passed the orchestrator's schema and council authorization checks."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    council_id: str
    actor_id: str
    proposal: CouncilProposal


class RequirementDraft(BaseModel):
    """Unassigned requirement proposed for a previously recorded business goal."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    text: str = Field(min_length=1, max_length=4000)
    priority: int = Field(default=3, ge=1, le=5)
    acceptance_criteria: tuple[str, ...] = Field(min_length=1)

    @field_validator("acceptance_criteria")
    @classmethod
    def require_measurable_criteria(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Do not promote criteria that cannot be evaluated with a numeric result."""
        if any(not is_measurable_acceptance_criterion(item) for item in value):
            raise ValueError("all acceptance criteria must include a comparator, number, and unit")
        return value


class RequirementMemoryRecord(BaseModel):
    """Requirement shape accepted by the central-memory requirements write gate."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    req_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    business_goal_id: str = Field(min_length=1, max_length=100)
    text: str = Field(min_length=1, max_length=4000)
    priority: int = Field(ge=1, le=5)
    acceptance_criteria: tuple[str, ...] = Field(min_length=1)

    @field_validator("acceptance_criteria")
    @classmethod
    def require_measurable_criteria(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Reject criteria that do not yield a deterministic pass/fail measurement."""
        if any(not is_measurable_acceptance_criterion(item) for item in value):
            raise ValueError("all acceptance criteria must include a comparator, number, and unit")
        return value


class DesignDraft(BaseModel):
    """Unassigned design decision linked to one or more existing requirements."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(min_length=1, max_length=4000)
    requirement_ids: tuple[str, ...] = Field(min_length=1)
    evidence: tuple[str, ...] = Field(min_length=1)

    @field_validator("requirement_ids")
    @classmethod
    def validate_requirement_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require unique, correctly formatted REQ links."""
        if any(not re.fullmatch(r"REQ-[0-9]{3}", item) for item in value):
            raise ValueError("designs must link to valid REQ-IDs")
        if len(set(value)) != len(value):
            raise ValueError("design requirement links must be unique")
        return value

    @field_validator("evidence")
    @classmethod
    def validate_design_evidence(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require evidence references for the submitted design decision."""
        if any(not item.strip() for item in value):
            raise ValueError("design evidence references must not be empty")
        return value


class DesignMemoryRecord(BaseModel):
    """DES-ID record accepted by the central-memory design write gate."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    des_id: str = Field(pattern=r"^DES-[0-9]{2,}$")
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(min_length=1, max_length=4000)
    requirement_ids: tuple[str, ...] = Field(min_length=1)
    evidence: tuple[str, ...] = Field(min_length=1)

    @field_validator("requirement_ids")
    @classmethod
    def validate_requirement_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require unique, correctly formatted REQ links."""
        if any(not re.fullmatch(r"REQ-[0-9]{3}", item) for item in value):
            raise ValueError("designs must link to valid REQ-IDs")
        if len(set(value)) != len(value):
            raise ValueError("design requirement links must be unique")
        return value

    @field_validator("evidence")
    @classmethod
    def validate_design_evidence(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require evidence references for the committed design decision."""
        if any(not item.strip() for item in value):
            raise ValueError("design evidence references must not be empty")
        return value


class ValidatedWriteService:
    """Orchestrator gate that validates reports before the central update agent."""

    def __init__(
        self,
        update_agent: CentralMemoryUpdateAgent,
        authorized_councils: frozenset[str],
    ) -> None:
        self._update_agent = update_agent
        self._authorized_councils = authorized_councils
        self._requirements_lock = RLock()
        self._designs_lock = RLock()

    def submit(
        self, principal: CouncilPrincipal, payload: CouncilProposal | dict[str, Any]
    ) -> Version:
        """Validate schema, reason, evidence, and council authority before committing."""
        self._authorize(principal)
        try:
            proposal = CouncilProposal.model_validate(payload)
        except ValidationError:
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "schema_validation_failed"
            )
            raise
        if principal.council_id == "requirements":
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "requirement_assignment_required"
            )
            raise ValueError("use submit_requirements to assign and link requirement IDs")
        if principal.council_id == "design":
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "design_assignment_required"
            )
            raise ValueError("use submit_designs to assign and link design IDs")
        validated = ValidatedProposal(
            council_id=principal.council_id,
            actor_id=principal.agent_id,
            proposal=proposal,
        )
        return self._update_agent.commit(validated)

    def submit_requirements(
        self,
        principal: CouncilPrincipal,
        business_goal_id: str,
        requirements: Sequence[RequirementDraft | dict[str, Any]],
        *,
        why: str,
        evidence: tuple[str, ...],
    ) -> Version:
        """Assign REQ-IDs and commit measurable requirements linked to a stored goal."""
        self._authorize(principal)
        if principal.council_id != "requirements":
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "unauthorized_council"
            )
            raise PermissionError("only the requirements council may submit requirements")
        with self._requirements_lock:
            goal_id = business_goal_id.strip()
            if not goal_id or goal_id not in self._central_goal_ids():
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "business_goal_not_linked"
                )
                raise ValueError("a business goal must already exist in central memory")
            try:
                drafts = tuple(RequirementDraft.model_validate(item) for item in requirements)
                if not drafts:
                    raise ValueError("at least one requirement is required")
            except (ValidationError, ValueError):
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "schema_validation_failed"
                )
                raise
            next_number = self._next_requirement_number()
            new_records = [
                RequirementMemoryRecord(
                    req_id=f"REQ-{next_number + index:03d}",
                    business_goal_id=goal_id,
                    text=draft.text,
                    priority=draft.priority,
                    acceptance_criteria=draft.acceptance_criteria,
                ).model_dump(mode="json")
                for index, draft in enumerate(drafts)
            ]
            existing_records = self._existing_requirement_records()
            try:
                proposal = CouncilProposal.model_validate(
                    {
                        "what": {"requirements": [*existing_records, *new_records]},
                        "why": why,
                        "evidence": evidence,
                    }
                )
            except ValidationError:
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "schema_validation_failed"
                )
                raise
            if goal_id not in self._central_goal_ids():
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "business_goal_not_linked"
                )
                raise ValueError("business goal must remain linked at commit time")
            return self._update_agent.commit(
                ValidatedProposal(
                    council_id=principal.council_id,
                    actor_id=principal.agent_id,
                    proposal=proposal,
                )
            )

    def submit_designs(
        self,
        principal: CouncilPrincipal,
        designs: Sequence[DesignDraft | dict[str, Any]],
        *,
        why: str,
    ) -> Version:
        """Assign DES-IDs and commit designs linked to existing central REQ-IDs."""
        self._authorize(principal)
        if principal.council_id != "design":
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "unauthorized_council"
            )
            raise PermissionError("only the design council may submit design decisions")
        with self._designs_lock:
            try:
                drafts = tuple(DesignDraft.model_validate(item) for item in designs)
                if not drafts:
                    raise ValueError("at least one design decision is required")
            except (ValidationError, ValueError):
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "schema_validation_failed"
                )
                raise
            known_requirement_ids = self._existing_requirement_ids()
            missing = {
                requirement_id
                for draft in drafts
                for requirement_id in draft.requirement_ids
                if requirement_id not in known_requirement_ids
            }
            if missing:
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "linked_requirement_missing"
                )
                raise ValueError(
                    "designs must link only to requirements in central memory: "
                    + ", ".join(sorted(missing))
                )
            next_number = self._next_design_number()
            new_records = [
                DesignMemoryRecord(
                    des_id=f"DES-{next_number + index:02d}",
                    title=draft.title,
                    summary=draft.summary,
                    requirement_ids=draft.requirement_ids,
                    evidence=draft.evidence,
                ).model_dump(mode="json")
                for index, draft in enumerate(drafts)
            ]
            existing_records = self._existing_design_records()
            try:
                proposal = CouncilProposal.model_validate(
                    {
                        "what": {"designs": [*existing_records, *new_records]},
                        "why": why,
                        "evidence": tuple(
                            evidence for draft in drafts for evidence in draft.evidence
                        ),
                    }
                )
            except ValidationError:
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "schema_validation_failed"
                )
                raise
            if not all(
                requirement_id in self._existing_requirement_ids()
                for draft in drafts
                for requirement_id in draft.requirement_ids
            ):
                self._update_agent.record_rejection(
                    principal.council_id, principal.agent_id, "linked_requirement_missing"
                )
                raise ValueError("linked requirement must remain in central memory at commit time")
            return self._update_agent.commit(
                ValidatedProposal(
                    council_id=principal.council_id,
                    actor_id=principal.agent_id,
                    proposal=proposal,
                )
            )

    def _authorize(self, principal: CouncilPrincipal) -> None:
        """Check council authorization before reading or mutating central memory."""
        if principal.council_id not in self._authorized_councils:
            self._update_agent.record_rejection(
                principal.council_id, principal.agent_id, "unauthorized_council"
            )
            raise PermissionError(f"council {principal.council_id!r} is not authorized")

    def _central_state(self) -> dict[str, Any]:
        """Read the latest validated project-truth state, if one exists."""
        return self._update_agent.latest_central_state()

    def _central_goal_ids(self) -> frozenset[str]:
        """Read IDs only from explicitly recorded business-goal objects."""
        goals = self._central_state().get("business_goals", ())
        if isinstance(goals, dict):
            return frozenset(str(goal_id) for goal_id in goals)
        if isinstance(goals, list):
            return frozenset(
                str(goal.get("goal_id"))
                for goal in goals
                if isinstance(goal, dict) and isinstance(goal.get("goal_id"), str)
            )
        return frozenset()

    def _existing_requirement_ids(self) -> frozenset[str]:
        """Collect assigned IDs from the central requirement catalog."""
        return frozenset(item["req_id"] for item in self._existing_requirement_records())

    def _existing_requirement_records(self) -> list[dict[str, Any]]:
        """Return persisted requirement records without accepting arbitrary shapes."""
        requirements = self._central_state().get("requirements", ())
        if not isinstance(requirements, list):
            return []
        return [
            item
            for item in requirements
            if isinstance(item, dict)
            and isinstance(item.get("req_id"), str)
            and re.fullmatch(r"REQ-[0-9]{3}", item["req_id"])
        ]

    def _next_requirement_number(self) -> int:
        """Allocate the next sequential ID based on committed central requirements."""
        numbers = [int(req_id[4:]) for req_id in self._existing_requirement_ids()]
        return max(numbers, default=0) + 1

    def _existing_design_records(self) -> list[dict[str, Any]]:
        """Return persisted DES records to preserve the append-only central projection."""
        designs = self._central_state().get("designs", ())
        if not isinstance(designs, list):
            return []
        return [
            item
            for item in designs
            if isinstance(item, dict)
            and isinstance(item.get("des_id"), str)
            and re.fullmatch(r"DES-[0-9]{2,}", item["des_id"])
        ]

    def _next_design_number(self) -> int:
        """Allocate the next sequential DES-ID from committed central design records."""
        numbers = [int(design["des_id"][4:]) for design in self._existing_design_records()]
        return max(numbers, default=0) + 1
