"""Evidence-backed design review and red-team STRIDE analysis. @req REQ-002"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Sequence
from typing import Any, Literal

import jsonschema
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.catalog.control_models import Control
from app.catalog.loader import CatalogContents
from app.councils.competitive import CompetitiveCouncil
from app.councils.contracts import (
    AgentOutput,
    CouncilOutcome,
    CouncilTask,
    EvidenceCitation,
    UntrustedDataBlock,
    ValidatedToolEvidence,
)
from app.json_types import JsonValue

StrideCategory = Literal[
    "spoofing",
    "tampering",
    "repudiation",
    "information_disclosure",
    "denial_of_service",
    "elevation_of_privilege",
]

_STRIDE_PREFIX = re.compile(
    r"^\s*STRIDE\s*:\s*([A-Za-z _-]+)\s*:\s*(.+)$",
    re.IGNORECASE | re.DOTALL,
)
_STRIDE_CATEGORY_NAMES: dict[str, StrideCategory] = {
    "spoofing": "spoofing",
    "tampering": "tampering",
    "repudiation": "repudiation",
    "information disclosure": "information_disclosure",
    "information_disclosure": "information_disclosure",
    "denial of service": "denial_of_service",
    "denial_of_service": "denial_of_service",
    "elevation of privilege": "elevation_of_privilege",
    "elevation_of_privilege": "elevation_of_privilege",
}
_COMPLEXITY_PATTERNS = (
    "microservices",
    "service mesh",
    "event sourcing",
    "event-driven",
    "cqrs",
    "saga",
    "distributed transaction",
    "sidecar",
)


class DesignRequirement(BaseModel):
    """Requirement in scope for the reviewed design."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    requirement_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    statement: str = Field(min_length=1, max_length=4000)
    evidence_ref: str = Field(min_length=1, max_length=2000)


class DesignComponent(BaseModel):
    """Logical component and its evidence-backed responsibility."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    component_id: str = Field(min_length=1, max_length=100)
    responsibility: str = Field(min_length=1, max_length=2000)
    evidence_ref: str = Field(min_length=1, max_length=2000)


class DesignRelationship(BaseModel):
    """Directed dependency between two named design components."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    source_id: str = Field(min_length=1, max_length=100)
    target_id: str = Field(min_length=1, max_length=100)
    evidence_ref: str = Field(min_length=1, max_length=2000)


class SchemaArtifact(BaseModel):
    """JSON Schema and sample instances included in the design."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_id: str = Field(min_length=1, max_length=200)
    schema_definition: dict[str, Any]
    examples: tuple[JsonValue, ...] = ()
    evidence_ref: str = Field(min_length=1, max_length=2000)


class DesignAnalysisRequest(BaseModel):
    """Structured design scope and source references for deterministic review."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=300)
    design_text: str = Field(min_length=1, max_length=20_000)
    source_ref: str = Field(min_length=1, max_length=2000)
    linked_requirements: tuple[DesignRequirement, ...] = Field(min_length=1)
    implemented_requirement_ids: tuple[str, ...] = ()
    components: tuple[DesignComponent, ...] = ()
    relationships: tuple[DesignRelationship, ...] = ()
    schemas: tuple[SchemaArtifact, ...] = ()

    @model_validator(mode="after")
    def validate_unique_identifiers(self) -> DesignAnalysisRequest:
        """Reject ambiguous duplicate requirement and component identifiers."""
        requirement_ids = tuple(item.requirement_id for item in self.linked_requirements)
        if len(set(requirement_ids)) != len(requirement_ids):
            raise ValueError("linked requirement IDs must be unique")
        if any(
            not re.fullmatch(r"REQ-[0-9]{3}", item) for item in self.implemented_requirement_ids
        ):
            raise ValueError("implemented requirement references must be valid REQ-IDs")
        if len(set(self.implemented_requirement_ids)) != len(self.implemented_requirement_ids):
            raise ValueError("implemented requirement IDs must be unique")
        component_ids = tuple(item.component_id for item in self.components)
        if len(set(component_ids)) != len(component_ids):
            raise ValueError("component IDs must be unique")
        return self


class StrideThreat(BaseModel):
    """STRIDE threat confirmed by the competitive council and tied to evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: StrideCategory
    description: str = Field(min_length=1, max_length=4000)
    mitigation: str = Field(min_length=1, max_length=4000)
    requirement_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    reported_by: str = Field(min_length=1, max_length=200)


class DesignPatchSuggestion(BaseModel):
    """Proposed, non-authoritative design patch linked to requirements and evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    description: str = Field(min_length=1, max_length=4000)
    requirement_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class DesignChecklistResult(BaseModel):
    """Outcome of one company architecture checklist control."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str
    title: str
    catalog_state: Literal["promoted", "draft"]
    status: Literal["matched", "gap"]
    evidence_ref: str
    remediation_hint: str


class ComplexityAssessment(BaseModel):
    """Heuristic complexity assessment with a simpler alternative when warranted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    score: int = Field(ge=0)
    potential_over_engineering: bool
    factors: tuple[str, ...]
    simpler_alternative: str | None
    evidence_ref: str


class ModularityFinding(BaseModel):
    """Coupling or modularity issue found in the component dependency graph."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: Literal["undefined_component", "high_fan_out", "dependency_cycle"]
    summary: str
    component_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    simpler_alternative: str


class SchemaReviewResult(BaseModel):
    """JSON Schema validity and example compatibility result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_id: str
    passed: bool
    issues: tuple[str, ...]
    evidence_ref: str


class RequirementDriftFinding(BaseModel):
    """Requirement omitted from the design, or unlinked requirement ID in the design."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    code: Literal["requirement_not_covered", "unknown_requirement_reference"]
    requirement_id: str
    summary: str
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class DesignAnalysisReport(BaseModel):
    """Advisory design analysis with traceable findings and proposals."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authority: Literal["advisory"] = "advisory"
    catalog_version: str
    stride_threats: tuple[StrideThreat, ...]
    rejected_stride_claims: int = Field(ge=0)
    unresolved_stride_candidates: tuple[str, ...]
    patches: tuple[DesignPatchSuggestion, ...]
    checklist: tuple[DesignChecklistResult, ...]
    complexity: ComplexityAssessment
    modularity_findings: tuple[ModularityFinding, ...]
    schema_reviews: tuple[SchemaReviewResult, ...]
    requirement_drift: tuple[RequirementDriftFinding, ...]
    human_review_required: bool


class DesignReviewResult(BaseModel):
    """Analysis report paired with the competitive council's auditable outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis: DesignAnalysisReport
    competitive_outcome: CouncilOutcome


class _DesignChecklistSpec(BaseModel):
    """Validated machine-checkable terms embedded in a company catalog control."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    match_any: tuple[str, ...] = Field(min_length=1)
    reject_any: tuple[str, ...] = ()


class DesignAnalyzer:
    """Run deterministic design checks and validate red-team claims against evidence."""

    def analyze(
        self,
        request: DesignAnalysisRequest,
        catalog: CatalogContents,
        red_team_output: AgentOutput | None = None,
    ) -> DesignAnalysisReport:
        """Analyze STRIDE, catalog checklists, complexity, modularity, schemas, and drift."""
        known_evidence = self._known_evidence_refs(request)
        stride_threats, rejected_claims = self._stride_threats(
            request, red_team_output, known_evidence
        )
        unresolved = self._unresolved_stride_candidates(request, stride_threats)
        complexity = self._complexity(request)
        modularity = self._modularity(request)
        schema_reviews = tuple(self._review_schema(item) for item in request.schemas)
        drift = self._requirement_drift(request)
        checklist = self._company_checklist(request, catalog)
        patches = tuple(
            DesignPatchSuggestion(
                description=threat.mitigation,
                requirement_ids=threat.requirement_ids,
                evidence_refs=threat.evidence_refs,
            )
            for threat in stride_threats
        )
        return DesignAnalysisReport(
            catalog_version=catalog.catalog_version,
            stride_threats=stride_threats,
            rejected_stride_claims=rejected_claims,
            unresolved_stride_candidates=unresolved,
            patches=patches,
            checklist=checklist,
            complexity=complexity,
            modularity_findings=modularity,
            schema_reviews=schema_reviews,
            requirement_drift=drift,
            human_review_required=bool(
                stride_threats
                or rejected_claims
                or unresolved
                or any(item.status == "gap" for item in checklist)
                or complexity.potential_over_engineering
                or modularity
                or any(not item.passed for item in schema_reviews)
                or drift
            ),
        )

    def _stride_threats(
        self,
        request: DesignAnalysisRequest,
        red_team_output: AgentOutput | None,
        known_evidence: frozenset[str],
    ) -> tuple[tuple[StrideThreat, ...], int]:
        if red_team_output is None:
            return (), 0
        requirements_by_id = {
            requirement.requirement_id: requirement for requirement in request.linked_requirements
        }
        threats: list[StrideThreat] = []
        rejected = 0
        for claim in red_team_output.counter_findings:
            parsed = _STRIDE_PREFIX.match(claim.statement)
            if parsed is None:
                rejected += 1
                continue
            category = _STRIDE_CATEGORY_NAMES.get(" ".join(parsed.group(1).casefold().split()))
            if category is None or any(
                not self._citation_is_known(citation, known_evidence, requirements_by_id)
                for citation in claim.citations
            ):
                rejected += 1
                continue
            evidence_refs = tuple(dict.fromkeys(item.reference for item in claim.citations))
            cited_requirements = tuple(
                item.reference
                for item in claim.citations
                if item.kind == "requirement" and item.reference in requirements_by_id
            )
            related_requirements = cited_requirements or tuple(requirements_by_id)
            threat_description = parsed.group(2).strip()
            threats.append(
                StrideThreat(
                    category=category,
                    description=threat_description,
                    mitigation=self._mitigation(category, threat_description, related_requirements),
                    requirement_ids=related_requirements,
                    evidence_refs=evidence_refs,
                    reported_by=red_team_output.agent_id,
                )
            )
        return tuple(threats), rejected

    @staticmethod
    def _citation_is_known(
        citation: EvidenceCitation,
        evidence_refs: frozenset[str],
        requirements_by_id: dict[str, DesignRequirement],
    ) -> bool:
        if citation.kind == "requirement":
            return citation.reference in requirements_by_id
        return citation.reference in evidence_refs

    @staticmethod
    def _mitigation(
        category: StrideCategory,
        description: str,
        requirement_ids: tuple[str, ...],
    ) -> str:
        if category == "spoofing" and any(
            term in description.casefold() for term in ("token", "replay", "bearer")
        ):
            linked = (
                " Link token validation to the verified principal in REQ-014."
                if ("REQ-014" in requirement_ids)
                else ""
            )
            return (
                "Issue single-use tokens with a one-time nonce; atomically consume each token "
                "and reject replay attempts." + linked
            )
        mitigations: dict[StrideCategory, str] = {
            "spoofing": (
                "Require verified identity and bind credentials to the authenticated principal."
            ),
            "tampering": (
                "Authenticate and integrity-protect state-changing messages and stored data."
            ),
            "repudiation": "Record append-only, signed audit events for the sensitive action.",
            "information_disclosure": (
                "Apply least-privilege access and encrypt sensitive data in transit and at rest."
            ),
            "denial_of_service": (
                "Apply request quotas, bounded work, and backpressure at service boundaries."
            ),
            "elevation_of_privilege": (
                "Enforce authorization at each service boundary using least privilege."
            ),
        }
        return mitigations[category]

    @staticmethod
    def _unresolved_stride_candidates(
        request: DesignAnalysisRequest,
        threats: tuple[StrideThreat, ...],
    ) -> tuple[str, ...]:
        text = request.design_text.casefold()
        token_replay_risk = (
            "token" in text
            and any(term in text for term in ("replay", "reuse", "reused"))
            and not _replay_safeguard_present(text)
        )
        spoofing_confirmed = any(
            threat.category == "spoofing"
            and any(term in threat.description.casefold() for term in ("token", "replay", "bearer"))
            for threat in threats
        )
        if token_replay_risk and not spoofing_confirmed:
            return ("Token replay risk was not confirmed by an evidence-backed STRIDE finding.",)
        return ()

    @staticmethod
    def _known_evidence_refs(request: DesignAnalysisRequest) -> frozenset[str]:
        refs = {
            request.source_ref,
            *(requirement.evidence_ref for requirement in request.linked_requirements),
            *(component.evidence_ref for component in request.components),
            *(relationship.evidence_ref for relationship in request.relationships),
            *(schema.evidence_ref for schema in request.schemas),
        }
        return frozenset(refs)

    @staticmethod
    def _complexity(request: DesignAnalysisRequest) -> ComplexityAssessment:
        design_text = request.design_text.casefold()
        patterns = tuple(pattern for pattern in _COMPLEXITY_PATTERNS if pattern in design_text)
        factors: list[str] = []
        score = max(0, len(request.components) - 6)
        if len(request.components) > 6:
            factors.append(f"{len(request.components)} separately modeled components")
        if patterns:
            score += max(0, len(patterns) - 1) * 2 + 1
            factors.append(f"advanced patterns present: {', '.join(patterns)}")
        excess_edges = max(0, len(request.relationships) - max(1, len(request.components) * 2))
        if excess_edges:
            score += excess_edges
            factors.append(f"{excess_edges} dependencies beyond a two-per-component baseline")
        potential = score >= 3
        simpler = None
        if potential:
            simpler = (
                "Consider one deployable modular monolith with explicit module boundaries; "
                "retain asynchronous messaging only where a requirement needs it."
                if len(request.components) <= 6
                else "Keep only deployment boundaries justified by requirements; collapse "
                "redundant layers and remove patterns without a documented need."
            )
        return ComplexityAssessment(
            score=score,
            potential_over_engineering=potential,
            factors=tuple(factors),
            simpler_alternative=simpler,
            evidence_ref=request.source_ref,
        )

    @staticmethod
    def _modularity(request: DesignAnalysisRequest) -> tuple[ModularityFinding, ...]:
        findings: list[ModularityFinding] = []
        component_ids = {item.component_id for item in request.components}
        adjacency: dict[str, list[DesignRelationship]] = defaultdict(list)
        out_degree: dict[str, int] = defaultdict(int)
        for relationship in request.relationships:
            if (
                relationship.source_id not in component_ids
                or relationship.target_id not in component_ids
            ):
                findings.append(
                    ModularityFinding(
                        code="undefined_component",
                        summary=(
                            f"Dependency {relationship.source_id!r} -> "
                            f"{relationship.target_id!r} references an undefined component."
                        ),
                        component_ids=(relationship.source_id, relationship.target_id),
                        evidence_refs=(relationship.evidence_ref,),
                        simpler_alternative=(
                            "Define the missing component or remove the stale dependency."
                        ),
                    )
                )
                continue
            adjacency[relationship.source_id].append(relationship)
            out_degree[relationship.source_id] += 1
        for component_id, degree in sorted(out_degree.items()):
            if degree > 3:
                refs = tuple(edge.evidence_ref for edge in adjacency[component_id])
                findings.append(
                    ModularityFinding(
                        code="high_fan_out",
                        summary=f"Component {component_id!r} depends on {degree} components.",
                        component_ids=(component_id,),
                        evidence_refs=refs,
                        simpler_alternative=(
                            "Split distinct responsibilities behind narrow interfaces and "
                            "remove dependencies not required by an explicit flow."
                        ),
                    )
                )
        findings.extend(DesignAnalyzer._dependency_cycles(component_ids, adjacency))
        return tuple(findings)

    @staticmethod
    def _dependency_cycles(
        component_ids: set[str],
        adjacency: dict[str, list[DesignRelationship]],
    ) -> tuple[ModularityFinding, ...]:
        visited: set[str] = set()
        active: list[str] = []
        active_set: set[str] = set()
        cycles: dict[tuple[str, ...], tuple[str, ...]] = {}

        def visit(component_id: str) -> None:
            visited.add(component_id)
            active.append(component_id)
            active_set.add(component_id)
            for edge in adjacency.get(component_id, []):
                target = edge.target_id
                if target in active_set:
                    cycle = tuple(active[active.index(target) :])
                    canonical = tuple(sorted(cycle))
                    cycles[canonical] = cycle
                elif target not in visited:
                    visit(target)
            active.pop()
            active_set.remove(component_id)

        for component_id in sorted(component_ids):
            if component_id not in visited:
                visit(component_id)
        results: list[ModularityFinding] = []
        for cycle in cycles.values():
            members = set(cycle)
            refs = tuple(
                edge.evidence_ref
                for source in members
                for edge in adjacency.get(source, [])
                if edge.target_id in members
            )
            results.append(
                ModularityFinding(
                    code="dependency_cycle",
                    summary=(
                        f"Components form a dependency cycle: {' -> '.join((*cycle, cycle[0]))}."
                    ),
                    component_ids=cycle,
                    evidence_refs=refs,
                    simpler_alternative=(
                        "Break the cycle with a one-way interface or a small shared contract "
                        "module."
                    ),
                )
            )
        return tuple(results)

    @staticmethod
    def _review_schema(schema: SchemaArtifact) -> SchemaReviewResult:
        issues: list[str] = []
        try:
            jsonschema.Draft202012Validator.check_schema(schema.schema_definition)
            validator = jsonschema.Draft202012Validator(
                schema.schema_definition,
                format_checker=jsonschema.FormatChecker(),
            )
            for index, example in enumerate(schema.examples, start=1):
                errors = sorted(
                    validator.iter_errors(example),
                    key=lambda error: tuple(str(part) for part in error.absolute_path),
                )
                issues.extend(
                    f"example {index} at {list(error.absolute_path)!r}: {error.message}"
                    for error in errors
                )
        except jsonschema.SchemaError as error:
            issues.append(f"invalid JSON Schema: {error.message}")
        return SchemaReviewResult(
            schema_id=schema.schema_id,
            passed=not issues,
            issues=tuple(issues),
            evidence_ref=schema.evidence_ref,
        )

    @staticmethod
    def _requirement_drift(
        request: DesignAnalysisRequest,
    ) -> tuple[RequirementDriftFinding, ...]:
        findings: list[RequirementDriftFinding] = []
        linked_ids = {item.requirement_id for item in request.linked_requirements}
        implemented_ids = set(request.implemented_requirement_ids)
        for requirement in request.linked_requirements:
            if requirement.requirement_id not in implemented_ids:
                findings.append(
                    RequirementDriftFinding(
                        code="requirement_not_covered",
                        requirement_id=requirement.requirement_id,
                        summary=(
                            f"Design does not identify coverage for {requirement.requirement_id}."
                        ),
                        evidence_refs=(request.source_ref, requirement.evidence_ref),
                    )
                )
        declared_ids = set(re.findall(r"\bREQ-[0-9]{3}\b", request.design_text))
        for requirement_id in sorted((implemented_ids | declared_ids) - linked_ids):
            findings.append(
                RequirementDriftFinding(
                    code="unknown_requirement_reference",
                    requirement_id=requirement_id,
                    summary=(
                        f"Design references {requirement_id}, which is not in the linked "
                        "requirement set."
                    ),
                    evidence_refs=(request.source_ref,),
                )
            )
        return tuple(findings)

    @staticmethod
    def _company_checklist(
        request: DesignAnalysisRequest,
        catalog: CatalogContents,
    ) -> tuple[DesignChecklistResult, ...]:
        combined_text = " ".join(
            [
                request.design_text,
                *(item.responsibility for item in request.components),
            ]
        ).casefold()
        promoted_ids = {control.control_id for control in catalog.promoted}
        controls: Sequence[Control] = (*catalog.promoted, *catalog.drafts)
        results: list[DesignChecklistResult] = []
        for control in controls:
            if control.framework != "company-custom" or control.sdlc_stage != "design":
                continue
            raw_rule = control.params.get("design_check")
            if raw_rule is None:
                continue
            try:
                rule = _DesignChecklistSpec.model_validate(raw_rule)
            except ValidationError as error:
                raise ValueError(
                    f"{control.control_id} has an invalid design_check catalog rule"
                ) from error
            matched = any(term.casefold() in combined_text for term in rule.match_any) and not any(
                term.casefold() in combined_text for term in rule.reject_any
            )
            results.append(
                DesignChecklistResult(
                    control_id=control.control_id,
                    title=control.title,
                    catalog_state="promoted" if control.control_id in promoted_ids else "draft",
                    status="matched" if matched else "gap",
                    evidence_ref=request.source_ref,
                    remediation_hint=control.remediation_hint,
                )
            )
        return tuple(results)


class DesignReviewCouncil:
    """Run the competitive sub-council and validate its STRIDE output."""

    def __init__(
        self,
        competitive_council: CompetitiveCouncil,
        analyzer: DesignAnalyzer | None = None,
    ) -> None:
        self._competitive_council = competitive_council
        self._analyzer = analyzer or DesignAnalyzer()

    def review(
        self,
        request: DesignAnalysisRequest,
        catalog: CatalogContents,
    ) -> DesignReviewResult:
        """Red-team untrusted design input, then return cited, validated STRIDE threats."""
        task = self._build_task(request)
        outcome = self._competitive_council.run(task)
        red_output = next(
            (
                output
                for output in outcome.outputs
                if output.agent_id == self._competitive_council.red_agent_id
            ),
            None,
        )
        analysis = self._analyzer.analyze(request, catalog, red_output)
        return DesignReviewResult(analysis=analysis, competitive_outcome=outcome)

    @staticmethod
    def _build_task(request: DesignAnalysisRequest) -> CouncilTask:
        """Put all repository-provided design content in untrusted data blocks."""
        data_blocks = [
            UntrustedDataBlock(source_ref=request.source_ref, content=request.design_text)
        ]
        data_blocks.extend(
            UntrustedDataBlock(
                source_ref=requirement.evidence_ref,
                content=f"{requirement.requirement_id}: {requirement.statement}",
            )
            for requirement in request.linked_requirements
        )
        data_blocks.extend(
            UntrustedDataBlock(
                source_ref=component.evidence_ref,
                content=f"{component.component_id}: {component.responsibility}",
            )
            for component in request.components
        )
        data_blocks.extend(
            UntrustedDataBlock(
                source_ref=schema.evidence_ref,
                content=json.dumps(
                    {
                        "schema_id": schema.schema_id,
                        "schema": schema.schema_definition,
                        "examples": schema.examples,
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                ),
            )
            for schema in request.schemas
        )
        evidence: tuple[ValidatedToolEvidence, ...] = ()
        lower = request.design_text.casefold()
        if (
            "token" in lower
            and any(term in lower for term in ("replay", "reuse", "reused"))
            and not _replay_safeguard_present(lower)
        ):
            evidence = (
                ValidatedToolEvidence(
                    fact_key="possible_token_replay",
                    value=(
                        "Design text mentions token replay or reuse without a single-use token "
                        "or one-time nonce safeguard."
                    ),
                    tool_name="design-rule-precheck",
                    result_ref=request.source_ref,
                ),
            )
        return CouncilTask(
            task_id=f"design-review:{request.title}",
            objective=(
                "Challenge the proposed design using STRIDE. Report each threat as "
                "'STRIDE:<category>: <description>' in counter_findings, cite exact design "
                "or REQ-ID evidence, and propose a narrow mitigation."
            ),
            data_blocks=tuple(data_blocks),
            scope="Design threat model for the supplied architecture evidence.",
            stop_condition="one_round",
            tool_evidence=evidence,
        )


def _replay_safeguard_present(text: str) -> bool:
    """Recognize stated single-use safeguards without treating negated claims as protection."""
    has_safeguard = any(phrase in text for phrase in ("single-use", "single use", "one-time nonce"))
    denies_safeguard = any(
        phrase in text
        for phrase in (
            "not single-use",
            "not single use",
            "without one-time nonce",
            "no single-use",
            "no single use",
        )
    )
    return has_safeguard and not denies_safeguard
