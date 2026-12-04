"""Deterministic requirement quality checks and advisory projections. @req REQ-001"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

NFRCategory = Literal["performance", "availability", "scalability", "security"]

_VAGUE_TERMS = (
    "fast",
    "quick",
    "easy",
    "intuitive",
    "user-friendly",
    "robust",
    "scalable",
    "secure",
    "reliable",
    "efficient",
)

_METRIC_PATTERN = re.compile(
    r"(?:<=|>=|==|<|>|at most|at least|no more than|no less than)\s*"
    r"\d+(?:\.\d+)?\s*(?:%|ms|s|sec(?:ond)?s?|min(?:ute)?s?|hours?|"
    r"requests?/s|rps|users?|items?|records?|bytes?|mb|gb|days?|usd|vulnerabilities|findings)"
    r"(?=\b|[\s,.;]|$)",
    re.IGNORECASE,
)

_CATEGORY_TERMS: dict[NFRCategory, tuple[str, ...]] = {
    "performance": (
        "performance",
        "latency",
        "response time",
        "throughput",
        "fast",
        "feedback",
    ),
    "availability": ("availability", "uptime", "outage", "reliability", "reliable"),
    "scalability": ("scalability", "scale", "traffic", "concurrent", "growth", "volume"),
    "security": (
        "security",
        "secure",
        "authentication",
        "authorization",
        "encryption",
        "credential",
        "vulnerability",
        "vulnerabilities",
        "findings",
        "privacy",
        "risk",
    ),
}

_NFR_CRITERIA: dict[NFRCategory, str] = {
    "performance": (
        "At 100 concurrent users, p95 response time for the scoped operation is <= 200 ms "
        "during a 10-minute load test."
    ),
    "availability": (
        "Monthly availability is >= 99.9%, measured from successful health checks over "
        "a rolling 30-day window."
    ),
    "scalability": (
        "At 2x the agreed baseline load, the service sustains >= 100 requests/s while "
        "p95 response time remains <= 500 ms in a 30-minute load test."
    ),
    "security": (
        "Unresolved critical or high vulnerability count is <= 0 vulnerabilities, "
        "and authorization test pass rate is >= 100%."
    ),
}

_GOAL_COVERAGE_TERMS: dict[str, tuple[str, ...]] = {
    "performance": _CATEGORY_TERMS["performance"],
    "availability": _CATEGORY_TERMS["availability"],
    "scalability": _CATEGORY_TERMS["scalability"],
    "security": _CATEGORY_TERMS["security"],
    "auditability": ("audit", "evidence", "traceability", "verification"),
    "compliance": ("compliance", "control", "required evidence"),
    "release_efficiency": ("release", "ci", "gate", "feedback"),
    "cost": ("cost", "budget", "spend"),
    "adoption": ("adoption", "users", "developer", "satisfaction"),
}

_GOAL_COVERAGE_PROPOSALS: dict[str, str] = {
    "performance": _NFR_CRITERIA["performance"],
    "availability": _NFR_CRITERIA["availability"],
    "scalability": _NFR_CRITERIA["scalability"],
    "security": _NFR_CRITERIA["security"],
    "auditability": (
        "Evidence-bundle verification succeeds for >= 100% of exported bundles; "
        "each bundle validates its signed manifest and hash chain."
    ),
    "compliance": (
        "Automatically collected mapped control evidence is >= 90% per "
        "authoritative run, measured by the evidence-coverage report."
    ),
    "release_efficiency": (
        "For changes of <= 1000 lines, p95 time from pull-request open to an authoritative "
        "gate result is <= 10 minutes."
    ),
    "cost": ("Median cost per authoritative run is <= 0.50 USD over a rolling 30-day window."),
    "adoption": (
        "Weekly active invited pilot developers are >= 60% of invitees by the end of week 8."
    ),
}

_SCOPE_HINTS: dict[NFRCategory, tuple[str, ...]] = {
    "performance": ("api", "service", "request", "ci", "runtime"),
    "availability": ("api", "service", "production", "runtime", "always-on"),
    "scalability": ("api", "service", "platform", "traffic", "growth"),
}

_CONFLICT_ANCHORS = (
    "mfa",
    "multi-factor authentication",
    "authentication",
    "authorization",
    "encryption",
    "availability",
    "retention",
    "logging",
    "public access",
    "response time",
)

_NEGATION_PATTERN = re.compile(
    r"\b(?:not|never|mustn't|shall not|should not|cannot|can't|disable|disabled|"
    r"forbid|forbidden|deny|denied|exclude|excluded|delete|deleted)\b",
    re.IGNORECASE,
)


class BusinessGoal(BaseModel):
    """Project goal used to check requirement coverage."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    goal_id: str = Field(pattern=r"^[A-Z][A-Z0-9-]{1,39}$")
    description: str = Field(min_length=1, max_length=2000)
    evidence_ref: str = Field(min_length=1, max_length=2000)


class RequirementInput(BaseModel):
    """Requirement and its current review metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    requirement_id: str | None = Field(default=None, pattern=r"^REQ-[0-9]{3}$")
    text: str = Field(min_length=1, max_length=4000)
    source_ref: str = Field(min_length=1, max_length=2000)
    priority: int = Field(default=3, ge=1, le=5, description="1 is highest priority")
    acceptance_criteria: tuple[str, ...] = ()
    scope: str | None = Field(default=None, max_length=2000)


class RequirementAnalysisRequest(BaseModel):
    """Trusted project scope and structured goals/requirements to analyze."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    project_scope: str = Field(min_length=1, max_length=4000)
    business_goals: tuple[BusinessGoal, ...] = Field(min_length=1)
    requirements: tuple[RequirementInput, ...] = Field(min_length=1)


class EvidenceFinding(BaseModel):
    """Advisory analysis finding with its source reference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    requirement_id: str
    message: str
    evidence_ref: str


class AcceptanceCriteriaResult(BaseModel):
    """Measurability result for one requirement's acceptance criteria."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requirement_id: str
    status: Literal["pass", "fail"]
    measurable_criteria: tuple[str, ...]
    unmeasurable_criteria: tuple[str, ...]
    proposed_criteria: tuple[str, ...]
    evidence_ref: str


class GoalCoverageSuggestion(BaseModel):
    """Missing requirement capability suggested for a linked business goal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    goal_id: str
    category: str
    suggested_requirement: str
    evidence_ref: str


class NFRChecklistItem(BaseModel):
    """Scope-aware non-functional requirement check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: NFRCategory
    applicable: bool
    status: Literal["covered", "missing", "not_applicable"]
    rationale: str
    proposed_criterion: str
    evidence_refs: tuple[str, ...]


class PriorityProjection(BaseModel):
    """Conflict report and priority-ranked advisory projection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    first_requirement_id: str
    second_requirement_id: str
    conflict: str
    first_priority: int
    second_priority: int
    projected_preference: str
    rationale: str
    evidence_refs: tuple[str, str]


class RequirementAnalysisReport(BaseModel):
    """Complete advisory requirement-quality report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authority: Literal["advisory"] = "advisory"
    ambiguities: tuple[EvidenceFinding, ...]
    goal_coverage_suggestions: tuple[GoalCoverageSuggestion, ...]
    priority_projections: tuple[PriorityProjection, ...]
    nfr_checklist: tuple[NFRChecklistItem, ...]
    acceptance_criteria: tuple[AcceptanceCriteriaResult, ...]


class RequirementAnalyzer:
    """Run reproducible, rule-based requirement checks without invoking a model."""

    def analyze(self, request: RequirementAnalysisRequest) -> RequirementAnalysisReport:
        """Analyze ambiguity, goal coverage, priorities, NFRs, and criteria."""
        ambiguities = tuple(
            finding
            for requirement in request.requirements
            if (finding := self._ambiguity(requirement)) is not None
        )
        return RequirementAnalysisReport(
            ambiguities=ambiguities,
            goal_coverage_suggestions=self._goal_suggestions(request),
            priority_projections=self._priority_projections(request.requirements),
            nfr_checklist=self._nfr_checklist(request),
            acceptance_criteria=tuple(
                self._acceptance_result(requirement) for requirement in request.requirements
            ),
        )

    @staticmethod
    def _ambiguity(requirement: RequirementInput) -> EvidenceFinding | None:
        lowered = requirement.text.casefold()
        terms = tuple(term for term in _VAGUE_TERMS if term in lowered)
        if not terms:
            return None
        identifier = requirement.requirement_id or "unassigned"
        return EvidenceFinding(
            code="ambiguous_unmeasured_term",
            requirement_id=identifier,
            message=f"Unmeasured term(s) {', '.join(terms)!r} need a defined metric and threshold.",
            evidence_ref=requirement.source_ref,
        )

    @staticmethod
    def _acceptance_result(requirement: RequirementInput) -> AcceptanceCriteriaResult:
        measurable = tuple(
            criterion
            for criterion in requirement.acceptance_criteria
            if _METRIC_PATTERN.search(criterion)
        )
        unmeasurable = tuple(
            criterion
            for criterion in requirement.acceptance_criteria
            if not _METRIC_PATTERN.search(criterion)
        )
        proposals = (
            ()
            if requirement.acceptance_criteria and not unmeasurable
            else (_proposed_criterion(requirement),)
        )
        return AcceptanceCriteriaResult(
            requirement_id=requirement.requirement_id or "unassigned",
            status="pass" if measurable and not unmeasurable else "fail",
            measurable_criteria=measurable,
            unmeasurable_criteria=unmeasurable,
            proposed_criteria=proposals,
            evidence_ref=requirement.source_ref,
        )

    @staticmethod
    def _goal_suggestions(
        request: RequirementAnalysisRequest,
    ) -> tuple[GoalCoverageSuggestion, ...]:
        suggestions: list[GoalCoverageSuggestion] = []
        for goal in request.business_goals:
            goal_text = goal.description.casefold()
            for category, terms in _GOAL_COVERAGE_TERMS.items():
                if not any(term in goal_text for term in terms):
                    continue
                if any(
                    any(term in requirement.text.casefold() for term in terms)
                    and _has_measurable_category_criterion(requirement, terms)
                    for requirement in request.requirements
                ):
                    continue
                suggestions.append(
                    GoalCoverageSuggestion(
                        goal_id=goal.goal_id,
                        category=category,
                        suggested_requirement=_GOAL_COVERAGE_PROPOSALS[category],
                        evidence_ref=goal.evidence_ref,
                    )
                )
        return tuple(suggestions)

    @staticmethod
    def _nfr_checklist(
        request: RequirementAnalysisRequest,
    ) -> tuple[NFRChecklistItem, ...]:
        scope_text = " ".join(
            [
                request.project_scope,
                *(goal.description for goal in request.business_goals),
                *(requirement.text for requirement in request.requirements),
                *(requirement.scope or "" for requirement in request.requirements),
            ]
        ).casefold()
        refs = tuple(item.source_ref for item in request.requirements)
        goal_refs = tuple(goal.evidence_ref for goal in request.business_goals)
        result: list[NFRChecklistItem] = []
        for category, terms in _CATEGORY_TERMS.items():
            applicable = (
                category == "security"
                or any(term in scope_text for term in terms)
                or any(hint in scope_text for hint in _SCOPE_HINTS.get(category, ()))
            )
            covered = any(
                any(term in requirement.text.casefold() for term in terms)
                and _has_measurable_category_criterion(requirement, terms)
                for requirement in request.requirements
            )
            status: Literal["covered", "missing", "not_applicable"] = (
                "not_applicable" if not applicable else "covered" if covered else "missing"
            )
            reason = (
                "Security applies to all project scopes."
                if category == "security"
                else "The project scope or goals mention this quality attribute."
                if applicable
                else "No scope or goal signal makes this quality attribute applicable."
            )
            result.append(
                NFRChecklistItem(
                    category=category,
                    applicable=applicable,
                    status=status,
                    rationale=reason,
                    proposed_criterion=_NFR_CRITERIA[category],
                    evidence_refs=refs + goal_refs,
                )
            )
        return tuple(result)

    @staticmethod
    def _priority_projections(
        requirements: tuple[RequirementInput, ...],
    ) -> tuple[PriorityProjection, ...]:
        projections: list[PriorityProjection] = []
        for index, first in enumerate(requirements):
            for second_index, second in enumerate(requirements[index + 1 :], start=index + 2):
                conflict = _find_conflict(first.text, second.text)
                if conflict is None:
                    continue
                first_id = first.requirement_id or f"draft-{index + 1}"
                second_id = second.requirement_id or f"draft-{second_index}"
                if first.priority < second.priority:
                    preference = first_id
                    rationale = f"{first_id} has the higher stated priority."
                elif second.priority < first.priority:
                    preference = second_id
                    rationale = f"{second_id} has the higher stated priority."
                else:
                    preference = "human_review_required"
                    rationale = "Equal priorities require human review."
                projections.append(
                    PriorityProjection(
                        first_requirement_id=first_id,
                        second_requirement_id=second_id,
                        conflict=conflict,
                        first_priority=first.priority,
                        second_priority=second.priority,
                        projected_preference=preference,
                        rationale=rationale,
                        evidence_refs=(first.source_ref, second.source_ref),
                    )
                )
        return tuple(projections)


def _find_conflict(first: str, second: str) -> str | None:
    """Return a conflict only when both requirements share an anchor and opposite polarity."""
    first_text = first.casefold()
    second_text = second.casefold()
    shared_anchors = tuple(
        anchor for anchor in _CONFLICT_ANCHORS if anchor in first_text and anchor in second_text
    )
    if not shared_anchors:
        return None
    first_negative = bool(_NEGATION_PATTERN.search(first_text))
    second_negative = bool(_NEGATION_PATTERN.search(second_text))
    if first_negative == second_negative:
        return None
    return f"Requirements make opposite statements about {', '.join(shared_anchors)}."


def _proposed_criterion(requirement: RequirementInput) -> str:
    """Choose a concrete proposal from terms in the requirement, not an asserted target."""
    text = requirement.text.casefold()
    if any(term in text for term in _CATEGORY_TERMS["performance"]):
        return _NFR_CRITERIA["performance"]
    if any(term in text for term in _CATEGORY_TERMS["availability"]):
        return _NFR_CRITERIA["availability"]
    if any(term in text for term in _CATEGORY_TERMS["scalability"]):
        return _NFR_CRITERIA["scalability"]
    if any(term in text for term in _CATEGORY_TERMS["security"]):
        return _NFR_CRITERIA["security"]
    return (
        "Acceptance test pass rate is >= 100% across 20 independent runs; "
        "each run records a pass/fail result and evidence reference."
    )


def _has_measurable_category_criterion(
    requirement: RequirementInput, terms: tuple[str, ...]
) -> bool:
    """Require a measurable criterion that actually measures the relevant quality."""
    return any(
        is_measurable_acceptance_criterion(criterion)
        and any(term in criterion.casefold() for term in terms)
        for criterion in requirement.acceptance_criteria
    )


def is_measurable_acceptance_criterion(value: str) -> bool:
    """Return whether a criterion states an explicit comparator, number, and unit."""
    return _METRIC_PATTERN.search(value) is not None
