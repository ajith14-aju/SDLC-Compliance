"""Testing, traceability, and security council checks. @req REQ-005"""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path

import pytest
from app.catalog.loader import load_catalog
from app.councils.config import CouncilConfig, WorkerConfig
from app.councils.contracts import AgentPrompt, CouncilTask, UntrustedDataBlock
from app.councils.testing import (
    LocalSentenceTransformerEmbedder,
    find_likely_duplicate_tests,
)
from app.councils.testing.council import TestingSecurityCouncil as SecurityCouncilAggregator
from app.councils.testing.similarity import PgVectorTestIndex
from app.councils.testing.similarity import (
    TestDocument as DocumentModel,
)
from app.councils.testing.similarity import (
    TestVectorMatch as VectorMatchModel,
)
from app.memory.blackboard import CouncilBlackboard
from app.memory.repository import CouncilPrincipal, Tier0SQLiteStore
from app.scanners.consolidated import consolidate_security_findings
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.ingest import ScannerReport, ingest_sarif_reports
from app.traceability import (
    TestExecutionEvidence as ExecutionEvidence,
)
from app.traceability import (
    build_traceability_report,
)
from pydantic import BaseModel
from sqlalchemy import create_engine

# @req REQ-005

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"


class FixedEmbedder:
    """Return fixed vectors so duplicate threshold tests require no model download."""

    model_id = "local:test-fixture"
    dimensions = 2

    def __init__(self, vectors: Sequence[Sequence[float]]) -> None:
        self.vectors = tuple(tuple(vector) for vector in vectors)

    def embed(self, texts: Sequence[str]) -> Sequence[Sequence[float]]:
        assert len(texts) == len(self.vectors)
        return self.vectors


class MemoryVectorIndex:
    """Small deterministic vector-index fake for unit tests."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str, str], tuple[str, str, tuple[float, ...]]] = {}

    def find_similar(
        self,
        *,
        workspace_id: str,
        model_id: str,
        vector: Sequence[float],
        threshold: float,
    ) -> Sequence[VectorMatchModel]:
        candidates: list[VectorMatchModel] = []
        for (stored_workspace, stored_model, test_id), item in self.items.items():
            if stored_workspace != workspace_id or stored_model != model_id:
                continue
            source_ref = item[0]
            stored_vector = item[2]
            similarity = sum(
                left * right for left, right in zip(vector, stored_vector, strict=True)
            )
            if similarity >= threshold:
                candidates.append(
                    VectorMatchModel(
                        test_id=test_id,
                        source_ref=source_ref,
                        cosine_similarity=similarity,
                    )
                )
        return tuple(sorted(candidates, key=lambda item: (-item.cosine_similarity, item.test_id)))

    def upsert(
        self,
        *,
        test_id: str,
        workspace_id: str,
        source_ref: str,
        content_hash: str,
        model_id: str,
        vector: Sequence[float],
    ) -> None:
        self.items[(workspace_id, model_id, test_id)] = (
            source_ref,
            content_hash,
            tuple(vector),
        )


def _execution(
    *,
    test_id: str = "TEST-005",
    line_coverage: float | None = 0.8,
) -> ExecutionEvidence:
    xml = (
        f'<testsuite><testcase classname="suite" name="{test_id} test" time="0.1">'
        "</testcase></testsuite>"
    ).encode()
    return ExecutionEvidence.from_junit(
        xml_report=xml,
        run_id="ci-run-1",
        commit_sha="a" * 40,
        workflow_ref=".github/workflows/tests.yml",
        line_coverage=line_coverage,
        coverage_evidence_ref=(None if line_coverage is None else "sha256:" + "b" * 64),
    )


# @test TEST-015
def test_junit_ingestion_is_content_addressed_and_rejects_xml_entities() -> None:
    evidence = _execution()

    assert evidence.cases[0].test_id == "TEST-005"
    assert evidence.cases[0].outcome == "passed"
    assert evidence.junit_evidence_ref.startswith("sha256:")
    assert evidence.authority == "advisory"

    with pytest.raises(ValueError, match="document type or entity"):
        ExecutionEvidence.from_junit(
            xml_report=b"<!DOCTYPE testsuite [<!ENTITY x 'unsafe'>]><testsuite/>",
            run_id="ci-run-1",
            commit_sha="a" * 40,
            workflow_ref="workflow.yml",
        )


# @test TEST-016
def test_traceability_gate_requires_links_execution_coverage_and_no_critical_defects() -> None:
    report = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={"tests/test_trace.py": "# @req REQ-005\n# @test TEST-005\n"},
        execution=_execution(),
        open_critical_defects=0,
        security_evidence_refs=("sha256:" + "c" * 64,),
    )

    assert report.requirement_coverage == 1
    assert report.line_coverage == 0.8
    assert report.authority == "advisory"
    assert report.gate_passed is True
    assert report.source_markers[0].source_path == "tests/test_trace.py"
    assert report.source_markers[0].line == 2

    blocked = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={"tests/test_trace.py": "# @req REQ-005\n# @test TEST-005\n"},
        execution=_execution(),
        open_critical_defects=1,
    )
    assert blocked.gate_passed is False
    assert blocked.open_critical_defects == 1


# @test TEST-017
def test_failed_ci_test_or_below_threshold_coverage_fails_the_quality_gate() -> None:
    failed_xml = (
        b'<testsuite><testcase classname="suite" name="TEST-005 test">'
        b"<failure /></testcase></testsuite>"
    )
    failed_execution = ExecutionEvidence.from_junit(
        xml_report=failed_xml,
        run_id="ci-run-2",
        commit_sha="c" * 40,
        workflow_ref="workflow.yml",
        line_coverage=0.79,
        coverage_evidence_ref="sha256:" + "d" * 64,
    )
    report = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={"tests/test_trace.py": "# @req REQ-005\n# @test TEST-005\n"},
        execution=failed_execution,
        open_critical_defects=0,
        security_evidence_refs=("sha256:" + "c" * 64,),
    )

    assert report.failed_test_count == 1
    assert report.gate_passed is False


# @test TEST-018
def test_traceability_reports_missing_orphan_and_stale_links_and_missing_evidence() -> None:
    report = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={"tests/test_trace.py": "# @req REQ-999\n# @test TEST-006\n"},
        execution=None,
        open_critical_defects=0,
        security_evidence_complete=False,
    )

    assert report.missing_requirements == ("REQ-005",)
    assert report.orphan_tests == ("TEST-006",)
    assert report.stale_requirements == ("REQ-999",)
    assert report.stale_requirement_locations[0].source_path == "tests/test_trace.py"
    assert report.stale_requirement_locations[0].line == 1
    assert report.missing_evidence == (
        "CI test-execution evidence",
        "line-coverage report",
        "complete security scan evidence",
    )
    assert report.gate_passed is False


# @test TEST-019
def test_traceability_flags_duplicate_test_markers_with_source_locations() -> None:
    report = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={
            "tests/test_trace.py": ("# @req REQ-005\n# @test TEST-005\n# @test TEST-005\n")
        },
        execution=_execution(),
        open_critical_defects=0,
        security_evidence_refs=("sha256:" + "c" * 64,),
    )

    assert report.duplicate_test_ids == ("TEST-005",)
    assert [marker.line for marker in report.source_markers] == [2, 3]
    assert report.gate_passed is False


# @test TEST-026
def test_traceability_parser_reads_comment_markers_not_fixture_strings() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    report = build_traceability_report(
        requirement_ids=("REQ-005",),
        test_sources={str(Path(__file__)): source},
        execution=None,
        open_critical_defects=0,
    )

    marker_ids = [marker.test_id for marker in report.source_markers]
    assert len(marker_ids) == 12
    assert len(marker_ids) == len(set(marker_ids))
    assert report.stale_requirements == ()


# @test TEST-020
def test_duplicate_test_suggestions_use_inclusive_threshold_and_require_review() -> None:
    index = MemoryVectorIndex()
    suggestions = find_likely_duplicate_tests(
        (
            DocumentModel(
                workspace_id="workspace-a",
                test_id="TEST-001",
                source_ref="tests/one.py",
                text="test one",
            ),
            DocumentModel(
                workspace_id="workspace-a",
                test_id="TEST-002",
                source_ref="tests/two.py",
                text="test two",
            ),
        ),
        embedder=FixedEmbedder(((1, 0), (0.9, math.sqrt(0.19)))),
        index=index,
    )

    assert len(suggestions) == 1
    assert suggestions[0].cosine_similarity == 0.9
    assert suggestions[0].status == "likely duplicates for human review"


# @test TEST-021
def test_duplicate_test_detector_ignores_below_threshold_and_rejects_remote_model_load(
    tmp_path: Path,
) -> None:
    suggestions = find_likely_duplicate_tests(
        (
            DocumentModel(
                workspace_id="workspace-a",
                test_id="TEST-001",
                source_ref="tests/one.py",
                text="test one",
            ),
            DocumentModel(
                workspace_id="workspace-a",
                test_id="TEST-002",
                source_ref="tests/two.py",
                text="test two",
            ),
        ),
        embedder=FixedEmbedder(((1, 0), (0.89, math.sqrt(1 - 0.89**2)))),
        index=MemoryVectorIndex(),
    )
    assert suggestions == ()

    with pytest.raises(FileNotFoundError):
        LocalSentenceTransformerEmbedder(tmp_path / "model-not-installed")


# @test TEST-022
def test_duplicate_test_detection_rejects_mixed_workspaces() -> None:
    with pytest.raises(ValueError, match="different workspaces"):
        find_likely_duplicate_tests(
            (
                DocumentModel(
                    workspace_id="workspace-a",
                    test_id="TEST-001",
                    source_ref="tests/one.py",
                    text="test one",
                ),
                DocumentModel(
                    workspace_id="workspace-b",
                    test_id="TEST-002",
                    source_ref="tests/two.py",
                    text="test two",
                ),
            ),
            embedder=FixedEmbedder(((1, 0), (0, 1))),
            index=MemoryVectorIndex(),
        )


# @test TEST-023
def test_duplicate_test_index_is_workspace_scoped_and_unavailable_in_sqlite() -> None:
    index = MemoryVectorIndex()
    first = DocumentModel(
        workspace_id="workspace-a",
        test_id="TEST-001",
        source_ref="tests/one.py",
        text="test one",
    )
    second = DocumentModel(
        workspace_id="workspace-b",
        test_id="TEST-002",
        source_ref="tests/two.py",
        text="test two",
    )

    find_likely_duplicate_tests((first,), embedder=FixedEmbedder(((1, 0),)), index=index)
    result = find_likely_duplicate_tests(
        (second,),
        embedder=FixedEmbedder(((1, 0),)),
        index=index,
    )

    assert result == ()
    engine = create_engine("sqlite://")
    try:
        with pytest.raises(ValueError, match="requires PostgreSQL"):
            PgVectorTestIndex(engine, workspace_id="workspace-a")
    finally:
        engine.dispose()


# @test TEST-024
def test_consolidated_security_view_groups_without_losing_findings() -> None:
    catalog = load_catalog(ROOT / "catalog")
    controls = {item.control_id: item for item in (*catalog.promoted, *catalog.drafts)}
    mappings = ScannerControlMappings.from_yaml(ROOT / "catalog" / "scanner-mappings.yaml")
    fixture_tools = (
        ("Semgrep", "semgrep.sarif"),
        ("CodeQL", "codeql.sarif"),
        ("SonarQube", "sonarqube.sarif"),
        ("ZAP", "zap.sarif"),
        ("gitleaks", "gitleaks-secret.sarif"),
        ("Trivy", "trivy.sarif"),
    )
    ingestion = ingest_sarif_reports(
        [
            ScannerReport(
                tool_name=tool,
                sarif=(FIXTURES / fixture).read_text(encoding="utf-8"),
            )
            for tool, fixture in fixture_tools
        ],
        mappings,
        controls,
    )

    view = consolidate_security_findings(ingestion)

    assert view.evidence_complete is True
    assert len(view.report_evidence_refs) == 6
    assert view.raw_result_count == 6
    assert view.unique_finding_count < view.raw_result_count
    assert view.duplicate_alerts_collapsed == (view.raw_result_count - view.unique_finding_count)
    assert len(view.findings_by_category["sast"]) == 1
    assert len(view.findings_by_category["dast"]) == 1
    assert len(view.findings_by_category["sca"]) == 1
    assert len(view.findings_by_category["secrets"]) == 1
    assert sum(map(len, view.findings_by_category.values())) == view.unique_finding_count


class CouncilLLM:
    """Return a security red-team challenge tied to the provided test source."""

    def __init__(self) -> None:
        self.citation = "test-suite"

    def complete(self, prompt: AgentPrompt, output_schema: type[BaseModel]) -> object:
        assert output_schema.__name__ == "AgentOutput"
        result: dict[str, object] = {
            "agent_id": prompt.agent_id,
            "summary": "Completed the assigned review.",
        }
        if prompt.agent_id == "security-red":
            result["counter_findings"] = [
                {
                    "statement": "The tests do not check replay of a used token.",
                    "citations": [{"kind": "evidence", "reference": self.citation}],
                }
            ]
        return result


# @test TEST-025
def test_testing_security_council_keeps_groups_separate_and_challenges_tests(
    tmp_path: Path,
) -> None:
    config = CouncilConfig(
        council_id="testing-security",
        workers=tuple(
            WorkerConfig(
                agent_id=agent_id,
                role=f"{agent_id} role",
                model="local/private-general",
                prompt_variant="review supplied evidence",
            )
            for agent_id in (
                "testing-blue",
                "testing-red",
                "security-blue",
                "security-red",
            )
        ),
    )
    llm = CouncilLLM()
    workers = config.build_workers(llm)

    def blackboard_factory(council_id: str) -> CouncilBlackboard:
        store = Tier0SQLiteStore(str(tmp_path / f"{council_id}.sqlite"))
        store.create_schema()
        return CouncilBlackboard(
            store,
            CouncilPrincipal(council_id=council_id, agent_id="council-runner"),
        )

    council = SecurityCouncilAggregator.from_workers(
        config=config,
        workers=workers,
        blackboard_factory=blackboard_factory,
    )
    task = CouncilTask(
        task_id="testing-run-1",
        objective="Review the test suite.",
        scope="tests/",
        data_blocks=(UntrustedDataBlock(source_ref="test-suite", content="test source"),),
    )

    result = council.review(
        testing_task=task,
        security_task=task.model_copy(update={"task_id": "security-run-1"}),
    )

    assert result.testing_team.council_id == "testing-security-testing"
    assert result.security_team.council_id == "testing-security-security"
    assert len(result.validated_security_challenges) == 1
    assert result.unverified_security_challenge_count == 0

    llm.citation = "not-supplied-evidence"
    unverified = council.review(
        testing_task=task.model_copy(update={"task_id": "testing-run-2"}),
        security_task=task.model_copy(update={"task_id": "security-run-2"}),
    )
    assert unverified.validated_security_challenges == ()
    assert unverified.unverified_security_challenge_count == 1
