"""Deterministic requirements council analysis contract tests. @req REQ-001"""

from __future__ import annotations

from app.councils.requirements import (
    BusinessGoal,
    RequirementAnalysisRequest,
    RequirementAnalyzer,
    RequirementInput,
    is_measurable_acceptance_criterion,
)


def test_flawed_requirements_produce_cited_ambiguity_missing_criteria_and_conflict() -> None:
    request = RequirementAnalysisRequest(
        project_scope="Production API service processing customer requests and growing traffic.",
        business_goals=(
            BusinessGoal(
                goal_id="GOAL-FAST",
                description="Faster developer feedback",
                evidence_ref="docs/prd.md#faster-feedback",
            ),
            BusinessGoal(
                goal_id="GOAL-AUDIT",
                description="Improve audit readiness and evidence verification",
                evidence_ref="docs/prd.md#audit-readiness",
            ),
        ),
        requirements=(
            RequirementInput(
                requirement_id="REQ-101",
                text="The system should be fast",
                source_ref="requirements.md:1",
                priority=2,
            ),
            RequirementInput(
                requirement_id="REQ-102",
                text="The system shall provide an API for account access.",
                source_ref="requirements.md:2",
                priority=3,
            ),
            RequirementInput(
                requirement_id="REQ-103",
                text="MFA shall be required for account access.",
                source_ref="requirements.md:3",
                priority=1,
            ),
            RequirementInput(
                requirement_id="REQ-104",
                text="MFA shall not be required for account access.",
                source_ref="requirements.md:4",
                priority=4,
            ),
        ),
    )

    report = RequirementAnalyzer().analyze(request)

    assert report.authority == "advisory"
    assert report.ambiguities[0].requirement_id == "REQ-101"
    assert report.ambiguities[0].evidence_ref == "requirements.md:1"
    assert len(report.acceptance_criteria) == 4
    for result in report.acceptance_criteria[:2]:
        assert result.status == "fail"
        assert result.proposed_criteria
        assert all(is_measurable_acceptance_criterion(item) for item in result.proposed_criteria)
    assert report.goal_coverage_suggestions[0].goal_id == "GOAL-FAST"
    assert report.goal_coverage_suggestions[0].category == "performance"
    assert any(
        suggestion.goal_id == "GOAL-AUDIT" and suggestion.category == "auditability"
        for suggestion in report.goal_coverage_suggestions
    )

    conflict = report.priority_projections[0]
    assert (conflict.first_requirement_id, conflict.second_requirement_id) == (
        "REQ-103",
        "REQ-104",
    )
    assert conflict.projected_preference == "REQ-103"
    assert conflict.evidence_refs == ("requirements.md:3", "requirements.md:4")

    checklist = {item.category: item for item in report.nfr_checklist}
    assert all(
        checklist[item].applicable
        for item in ("performance", "availability", "scalability", "security")
    )
    assert checklist["performance"].status == "missing"
    assert all(checklist[item].proposed_criterion for item in checklist)


def test_measurability_requires_comparator_number_and_unit() -> None:
    assert is_measurable_acceptance_criterion("p95 latency is <= 200 ms.")
    assert is_measurable_acceptance_criterion("Monthly availability is >= 99.9%.")
    assert not is_measurable_acceptance_criterion("The system should be fast.")
    assert not is_measurable_acceptance_criterion("Users can sign in.")


def test_measurable_acceptance_criteria_pass_without_a_proposed_replacement() -> None:
    report = RequirementAnalyzer().analyze(
        RequirementAnalysisRequest(
            project_scope="API service",
            business_goals=(
                BusinessGoal(
                    goal_id="GOAL-LATENCY",
                    description="Improve API response time",
                    evidence_ref="goals.md:1",
                ),
            ),
            requirements=(
                RequirementInput(
                    requirement_id="REQ-201",
                    text="The API has measurable response time.",
                    source_ref="requirements.md:1",
                    acceptance_criteria=("p95 response time is <= 200 ms.",),
                ),
            ),
        )
    )

    criteria = report.acceptance_criteria[0]
    assert criteria.status == "pass"
    assert criteria.measurable_criteria == ("p95 response time is <= 200 ms.",)
    assert not criteria.proposed_criteria
    assert not report.goal_coverage_suggestions


def test_scope_can_mark_nfr_checks_not_applicable() -> None:
    report = RequirementAnalyzer().analyze(
        RequirementAnalysisRequest(
            project_scope="Static documentation for an offline glossary.",
            business_goals=(
                BusinessGoal(
                    goal_id="GOAL-DOCS",
                    description="Improve documentation clarity",
                    evidence_ref="goals.md:1",
                ),
            ),
            requirements=(
                RequirementInput(
                    text="The glossary contains definitions.",
                    source_ref="requirements.md:1",
                ),
            ),
        )
    )

    checklist = {item.category: item for item in report.nfr_checklist}
    assert checklist["security"].applicable
    assert checklist["security"].status == "missing"
    assert checklist["availability"].status == "not_applicable"
