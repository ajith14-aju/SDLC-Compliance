"""Requirement-to-test traceability and CI quality gates. @req REQ-005"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_REQ_MARKER = re.compile(r"^\s*(?:#|//|/\*|--|<!--|\*)\s*@req\s+(REQ-[0-9]{3})\b")
_TEST_SOURCE_MARKER = re.compile(
    r"^\s*(?:#|//|/\*|--|<!--|\*)\s*@test\s+(TEST-[0-9]{3})\b",
)
_REQ_ID = re.compile(r"^REQ-[0-9]{3}$")
_TEST_ID = re.compile(r"\bTEST-[0-9]{3}\b")
_TEST_PROPERTY = re.compile(r"^(?:test_id|test_marker)$", re.IGNORECASE)
_MAX_JUNIT_BYTES = 10 * 1024 * 1024


class TestExecutionCase(BaseModel):
    """One validated test result extracted from a CI JUnit report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(min_length=1, max_length=2000)
    test_id: str | None = Field(default=None, pattern=r"^TEST-[0-9]{3}$")
    outcome: Literal["passed", "failed", "error", "skipped"]
    duration_seconds: float = Field(default=0, ge=0, allow_inf_nan=False)


class TestExecutionEvidence(BaseModel):
    """Content-addressed CI execution evidence; absent coverage is never a pass."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1, max_length=300)
    commit_sha: str = Field(pattern=r"^[0-9a-fA-F]{40,64}$")
    workflow_ref: str = Field(min_length=1, max_length=1000)
    authority: Literal["advisory"] = "advisory"
    junit_evidence_ref: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    cases: tuple[TestExecutionCase, ...]
    line_coverage: float | None = Field(default=None, ge=0, le=1, allow_inf_nan=False)
    coverage_evidence_ref: str | None = Field(
        default=None,
        pattern=r"^sha256:[0-9a-f]{64}$",
    )

    @model_validator(mode="after")
    def require_coverage_reference(self) -> TestExecutionEvidence:
        """Require a source artifact whenever the coverage measurement is present."""
        if (self.line_coverage is None) != (self.coverage_evidence_ref is None):
            raise ValueError("line coverage and its evidence reference must be provided together")
        return self

    @classmethod
    def from_junit(
        cls,
        *,
        xml_report: bytes,
        run_id: str,
        commit_sha: str,
        workflow_ref: str,
        line_coverage: float | None = None,
        coverage_evidence_ref: str | None = None,
    ) -> TestExecutionEvidence:
        """Validate JUnit XML and retain a SHA-256 reference to its exact bytes."""
        if not xml_report or len(xml_report) > _MAX_JUNIT_BYTES:
            raise ValueError("JUnit report must be non-empty and no larger than 10 MiB")
        if (
            b"\0" in xml_report
            or b"<!DOCTYPE" in xml_report.upper()
            or b"<!ENTITY" in xml_report.upper()
        ):
            raise ValueError("JUnit report must not declare a document type or entity")
        try:
            root = ET.fromstring(xml_report)
        except ET.ParseError as exc:
            raise ValueError("JUnit report is not valid XML") from exc
        if root.tag not in {"testsuite", "testsuites"}:
            raise ValueError("JUnit report root must be testsuite or testsuites")

        cases: list[TestExecutionCase] = []
        for item in root.iter("testcase"):
            outcome: Literal["passed", "failed", "error", "skipped"] = "passed"
            if item.find("failure") is not None:
                outcome = "failed"
            elif item.find("error") is not None:
                outcome = "error"
            elif item.find("skipped") is not None:
                outcome = "skipped"
            case_name = item.get("name", "")
            classname = item.get("classname", "")
            marker_text = f"{case_name} {classname}"
            for prop in item.findall("./properties/property"):
                if _TEST_PROPERTY.fullmatch(prop.get("name", "")):
                    marker_text += f" {prop.get('value', '')}"
            test_ids = sorted(set(_TEST_ID.findall(marker_text)))
            if len(test_ids) > 1:
                raise ValueError(f"JUnit testcase {case_name!r} has multiple TEST-ID markers")
            try:
                duration = float(item.get("time", "0"))
            except ValueError as exc:
                raise ValueError(f"JUnit testcase {case_name!r} has an invalid duration") from exc
            cases.append(
                TestExecutionCase(
                    name=f"{classname}::{case_name}" if classname else case_name,
                    test_id=test_ids[0] if test_ids else None,
                    outcome=outcome,
                    duration_seconds=duration,
                )
            )
        return cls(
            run_id=run_id,
            commit_sha=commit_sha,
            workflow_ref=workflow_ref,
            junit_evidence_ref="sha256:" + hashlib.sha256(xml_report).hexdigest(),
            cases=tuple(cases),
            line_coverage=line_coverage,
            coverage_evidence_ref=coverage_evidence_ref,
        )


class RequirementTestLink(BaseModel):
    """Known requirement and its source-linked tests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requirement_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    test_ids: tuple[str, ...]


class TestMarkerReference(BaseModel):
    """Source location of a TEST marker and the REQ markers active at that line."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    test_id: str = Field(pattern=r"^TEST-[0-9]{3}$")
    source_path: str = Field(min_length=1, max_length=2000)
    line: int = Field(ge=1)
    requirement_ids: tuple[str, ...]


class RequirementMarkerReference(BaseModel):
    """Source location of a stale REQ marker."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    requirement_id: str = Field(pattern=r"^REQ-[0-9]{3}$")
    source_path: str = Field(min_length=1, max_length=2000)
    line: int = Field(ge=1)


class TraceabilityReport(BaseModel):
    """Full traceability and execution gate, with every failure category explicit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    links: tuple[RequirementTestLink, ...]
    requirement_coverage: float = Field(ge=0, le=1)
    authority: Literal["advisory"] = "advisory"
    ci_evidence_ref: str | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    coverage_evidence_ref: str | None = Field(
        default=None,
        pattern=r"^sha256:[0-9a-f]{64}$",
    )
    security_evidence_refs: tuple[str, ...]
    security_evidence_complete: bool
    missing_requirements: tuple[str, ...]
    source_markers: tuple[TestMarkerReference, ...]
    orphan_tests: tuple[str, ...]
    stale_requirements: tuple[str, ...]
    stale_requirement_locations: tuple[RequirementMarkerReference, ...]
    duplicate_test_ids: tuple[str, ...]
    unexecuted_tests: tuple[str, ...]
    requirements_without_passing_tests: tuple[str, ...]
    line_coverage: float | None
    line_coverage_threshold: float = Field(default=0.8, ge=0, le=1)
    open_critical_defects: int = Field(ge=0)
    missing_evidence: tuple[str, ...]
    failed_test_count: int = Field(ge=0)
    gate_passed: bool

    @field_validator("security_evidence_refs")
    @classmethod
    def validate_security_evidence_refs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require one valid content-addressed scanner report reference per entry."""
        if any(re.fullmatch(r"sha256:[0-9a-f]{64}", ref) is None for ref in value):
            raise ValueError("security evidence references must be SHA-256 references")
        return value

    @model_validator(mode="after")
    def validate_evidence_references(self) -> TraceabilityReport:
        """Keep run and coverage evidence references consistent with their measurements."""
        if (self.ci_evidence_ref is None) != (
            "CI test-execution evidence" in self.missing_evidence
        ):
            raise ValueError("CI evidence reference does not match the evidence report")
        if (self.coverage_evidence_ref is None) != (
            self.line_coverage is None or "line-coverage report" in self.missing_evidence
        ):
            raise ValueError("coverage evidence reference does not match the coverage report")
        if self.security_evidence_complete and not self.security_evidence_refs:
            raise ValueError("complete security evidence requires report references")
        if (not self.security_evidence_complete) != (
            "complete security scan evidence" in self.missing_evidence
        ):
            raise ValueError("security evidence completeness does not match the report")
        return self

    @model_validator(mode="after")
    def validate_derived_gate(self) -> TraceabilityReport:
        """Prevent a serialized report from claiming a pass contrary to its evidence."""
        expected_coverage = (
            1.0
            if not self.links
            else sum(bool(link.test_ids) for link in self.links) / len(self.links)
        )
        if self.requirement_coverage != expected_coverage:
            raise ValueError("requirement_coverage does not match the traceability links")
        expected_missing = tuple(
            sorted(link.requirement_id for link in self.links if not link.test_ids)
        )
        if self.missing_requirements != expected_missing:
            raise ValueError("missing_requirements does not match the traceability links")
        expected_gate = (
            not self.missing_requirements
            and not self.stale_requirements
            and not self.duplicate_test_ids
            and not self.unexecuted_tests
            and not self.requirements_without_passing_tests
            and self.ci_evidence_ref is not None
            and self.coverage_evidence_ref is not None
            and bool(self.security_evidence_refs)
            and self.security_evidence_complete
            and self.line_coverage is not None
            and self.line_coverage >= self.line_coverage_threshold
            and self.open_critical_defects == 0
            and not self.missing_evidence
            and self.failed_test_count == 0
        )
        if self.gate_passed != expected_gate:
            raise ValueError("gate_passed does not match the report's evidence and thresholds")
        return self


def build_traceability_report(
    *,
    requirement_ids: Sequence[str],
    test_sources: Mapping[str, str],
    execution: TestExecutionEvidence | None,
    open_critical_defects: int,
    security_evidence_refs: Sequence[str] = (),
    security_evidence_complete: bool = True,
    line_coverage_threshold: float = 0.8,
) -> TraceabilityReport:
    """Parse REQ/TEST markers and evaluate traceability, CI, coverage, and defect gates."""
    known_requirements = set(requirement_ids)
    if any(_REQ_ID.fullmatch(item) is None for item in known_requirements):
        raise ValueError("requirement_ids must contain only REQ-### identifiers")
    if len(known_requirements) != len(requirement_ids):
        raise ValueError("requirement_ids must be unique")
    if not 0 <= line_coverage_threshold <= 1:
        raise ValueError("line_coverage_threshold must be between zero and one")
    if open_critical_defects < 0:
        raise ValueError("open_critical_defects must not be negative")

    test_to_requirements: dict[str, set[str]] = {}
    source_locations: dict[str, set[tuple[str, int]]] = {}
    stale_requirements: set[str] = set()
    stale_locations: list[RequirementMarkerReference] = []
    source_markers: list[TestMarkerReference] = []
    for path, content in sorted(test_sources.items()):
        active_requirements: set[str] = set()
        for line_number, line in enumerate(content.splitlines(), start=1):
            requirement_markers = set(_REQ_MARKER.findall(line))
            stale_on_line = requirement_markers - known_requirements
            stale_requirements.update(stale_on_line)
            stale_locations.extend(
                RequirementMarkerReference(
                    requirement_id=requirement_id,
                    source_path=path,
                    line=line_number,
                )
                for requirement_id in sorted(stale_on_line)
            )
            active_requirements.update(requirement_markers & known_requirements)
            for test_id in set(_TEST_SOURCE_MARKER.findall(line)):
                test_to_requirements.setdefault(test_id, set()).update(active_requirements)
                source_locations.setdefault(test_id, set()).add((path, line_number))
                source_markers.append(
                    TestMarkerReference(
                        test_id=test_id,
                        source_path=path,
                        line=line_number,
                        requirement_ids=tuple(sorted(active_requirements)),
                    )
                )

    req_to_tests: dict[str, set[str]] = {item: set() for item in known_requirements}
    for test_id, linked_requirements in test_to_requirements.items():
        for requirement_id in linked_requirements:
            req_to_tests[requirement_id].add(test_id)

    missing_requirements = tuple(
        sorted(requirement_id for requirement_id, test_ids in req_to_tests.items() if not test_ids)
    )
    orphan_tests = tuple(
        sorted(test_id for test_id, linked in test_to_requirements.items() if not linked)
    )
    duplicate_test_ids = tuple(
        sorted(test_id for test_id, locations in source_locations.items() if len(locations) > 1)
    )
    links = tuple(
        RequirementTestLink(
            requirement_id=requirement_id,
            test_ids=tuple(sorted(test_ids)),
        )
        for requirement_id, test_ids in sorted(req_to_tests.items())
    )
    requirement_coverage = (
        1.0
        if not known_requirements
        else (len(known_requirements) - len(missing_requirements)) / len(known_requirements)
    )

    missing_evidence: list[str] = []
    if execution is None:
        missing_evidence.append("CI test-execution evidence")
        missing_evidence.append("line-coverage report")
        ci_evidence_ref = None
        executed_ids: set[str] = set()
        passed_ids: set[str] = set()
        failed_test_count = 0
        line_coverage = None
    else:
        ci_evidence_ref = execution.junit_evidence_ref
        executed_ids = {case.test_id for case in execution.cases if case.test_id is not None}
        passed_ids = {
            case.test_id
            for case in execution.cases
            if case.test_id is not None and case.outcome == "passed"
        }
        failed_test_count = sum(case.outcome in {"failed", "error"} for case in execution.cases)
        line_coverage = execution.line_coverage
        coverage_evidence_ref = execution.coverage_evidence_ref
        if execution.line_coverage is None:
            missing_evidence.append("line-coverage report")
    if execution is None:
        coverage_evidence_ref = None
    valid_security_refs = tuple(sorted(set(security_evidence_refs)))
    actual_security_evidence_complete = security_evidence_complete and bool(valid_security_refs)
    if not actual_security_evidence_complete:
        missing_evidence.append("complete security scan evidence")

    all_test_ids = set(test_to_requirements)
    unexecuted_tests = tuple(sorted(all_test_ids - executed_ids))
    requirements_without_passing_tests = tuple(
        sorted(
            requirement_id
            for requirement_id, linked_ids in req_to_tests.items()
            if not linked_ids.intersection(passed_ids)
        )
    )
    line_coverage_passed = line_coverage is not None and line_coverage >= line_coverage_threshold
    gate_passed = (
        not missing_requirements
        and not stale_requirements
        and not duplicate_test_ids
        and not unexecuted_tests
        and not requirements_without_passing_tests
        and execution is not None
        and failed_test_count == 0
        and line_coverage_passed
        and open_critical_defects == 0
        and actual_security_evidence_complete
    )
    return TraceabilityReport(
        links=links,
        requirement_coverage=requirement_coverage,
        ci_evidence_ref=ci_evidence_ref,
        coverage_evidence_ref=coverage_evidence_ref,
        security_evidence_refs=valid_security_refs,
        security_evidence_complete=actual_security_evidence_complete,
        missing_requirements=missing_requirements,
        source_markers=tuple(
            sorted(
                source_markers, key=lambda marker: (marker.source_path, marker.line, marker.test_id)
            )
        ),
        orphan_tests=orphan_tests,
        stale_requirements=tuple(sorted(stale_requirements)),
        stale_requirement_locations=tuple(
            sorted(
                stale_locations,
                key=lambda marker: (
                    marker.requirement_id,
                    marker.source_path,
                    marker.line,
                ),
            )
        ),
        duplicate_test_ids=duplicate_test_ids,
        unexecuted_tests=unexecuted_tests,
        requirements_without_passing_tests=requirements_without_passing_tests,
        line_coverage=line_coverage,
        line_coverage_threshold=line_coverage_threshold,
        open_critical_defects=open_critical_defects,
        missing_evidence=tuple(missing_evidence),
        failed_test_count=failed_test_count,
        gate_passed=gate_passed,
    )
