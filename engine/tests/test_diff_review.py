"""Diff-scoped development review tests. @req REQ-003"""

from __future__ import annotations

from pathlib import Path
from typing import cast

from app.catalog.loader import load_catalog
from app.councils import HybridCouncil, ScriptedFakeLLM, WorkerAgent, WorkerConfig
from app.councils.contracts import CouncilOutcome, UntrustedDataBlock
from app.councils.development.diff_review import (
    CodeReviewRequest,
    DependencyAcceptanceCriterion,
    DependencyArtifact,
    DiffReviewAnalyzer,
    DiffReviewWorkflow,
    InMemoryReviewCache,
    LocalPrivateReviewPayloadGate,
    PreparedReviewPayload,
    SonarMetrics,
    parse_unified_diff,
)
from app.memory.blackboard import CouncilBlackboard
from app.memory.repository import CouncilPrincipal, Tier0SQLiteStore
from app.orchestrator.budgets import OrchestrationLimits
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.ingest import ScannerReport

ROOT = Path(__file__).resolve().parents[2]
CATALOG = load_catalog(ROOT / "catalog")
MAPPINGS = ScannerControlMappings(
    rules={
        "semgrep:*": "CTRL-CUSTOM-002",
        "codeql:*": "CTRL-CUSTOM-002",
    }
)


def _diff(path: str = "src/service.py", added: str = "return value") -> str:
    return (
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -1,1 +1,1 @@\n"
        "-old_value\n"
        f"+{added}\n"
    )


def _sarif(tool: str = "Semgrep", line: int = 1) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": tool, "rules": [{"id": "test-rule"}]}},
                "results": [
                    {
                        "ruleId": "test-rule",
                        "level": "error",
                        "message": {"text": "Untrusted scanner message"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/service.py"},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_unified_diff_tracks_changed_lines_and_conflicts() -> None:
    diff = _diff(added="<<<<<<< merge-head")

    parsed = parse_unified_diff(diff)

    assert parsed[0].path == "src/service.py"
    assert parsed[0].added_lines[0].line_number == 1
    assert parsed[0].conflicts[0].evidence_ref == "diff:src/service.py:1"
    assert parsed[0].conflicts[0].control_id == "CTRL-CUSTOM-012"


def test_unified_diff_rejects_incomplete_hunks_and_handles_new_files() -> None:
    incomplete = _diff().replace("@@ -1,1 +1,1 @@", "@@ -1,2 +1,1 @@")
    added_file = (
        "diff --git a/src/new.py b/src/new.py\n"
        "--- /dev/null\n"
        "+++ b/src/new.py\n"
        "@@ -0,0 +1 @@\n"
        "+pass\n"
    )

    try:
        parse_unified_diff(incomplete)
    except ValueError as error:
        assert "line counts" in str(error)
    else:
        raise AssertionError("an incomplete hunk was accepted")

    parsed = parse_unified_diff(added_file)
    assert parsed[0].path == "src/new.py"
    assert parsed[0].added_lines[0].line_number == 1


def test_sarif_is_filtered_to_changed_lines_and_cached_by_content_hash() -> None:
    cache = InMemoryReviewCache()
    analyzer = DiffReviewAnalyzer(cache)
    request = CodeReviewRequest(
        unified_diff=_diff(),
        scanner_reports=(ScannerReport(tool_name="Semgrep", sarif=_sarif(line=1)),),
    )

    first = analyzer.review(request, CATALOG, MAPPINGS)
    second = analyzer.review(request, CATALOG, MAPPINGS)
    changed = analyzer.review(
        request.model_copy(update={"unified_diff": _diff(added="return changed")}),
        CATALOG,
        MAPPINGS,
    )

    assert len(first.scanner_findings) == 1
    assert first.scanner_findings[0].kind == "insecure_pattern"
    assert first.scanner_findings[0].explanation == (
        "High-risk dynamic-code and unsafe-deserialization APIs require an approved exception."
    )
    assert first.scanner_findings[0].explanation != "Untrusted scanner message"
    assert second.cache_hit
    assert not changed.cache_hit
    assert changed.content_hash != first.content_hash


def test_findings_on_unchanged_lines_are_not_included() -> None:
    report = DiffReviewAnalyzer().review(
        CodeReviewRequest(
            unified_diff=_diff(),
            scanner_reports=(ScannerReport(tool_name="Semgrep", sarif=_sarif(line=9)),),
        ),
        CATALOG,
        MAPPINGS,
    )

    assert report.scanner_findings == ()


def test_unmapped_scanner_rules_are_not_emitted_as_catalog_findings() -> None:
    report = DiffReviewAnalyzer().review(
        CodeReviewRequest(
            unified_diff=_diff(),
            scanner_reports=(ScannerReport(tool_name="Semgrep", sarif=_sarif()),),
        ),
        CATALOG,
        ScannerControlMappings(rules={"other-tool:*": "CTRL-CUSTOM-002"}),
    )

    assert report.scanner_findings == ()
    assert report.scanner_errors[0].code == "invalid_mapping_target"
    assert "sha256:" in report.scanner_errors[0].message


def test_sarif_multilocation_finding_keeps_only_changed_location() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "test-rule"}]}},
                "results": [
                    {
                        "ruleId": "test-rule",
                        "level": "error",
                        "message": {"text": "Untrusted scanner message"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/unchanged.py"},
                                    "region": {"startLine": 1},
                                }
                            },
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "C:/checkout/src/service.py"},
                                    "region": {"startLine": 1},
                                }
                            },
                        ],
                    }
                ],
            }
        ],
    }

    report = DiffReviewAnalyzer().review(
        CodeReviewRequest(
            unified_diff=_diff(),
            scanner_reports=(ScannerReport(tool_name="CodeQL", sarif=sarif),),
        ),
        CATALOG,
        MAPPINGS,
    )

    assert len(report.scanner_findings) == 1
    assert report.scanner_findings[0].file == "src/service.py"
    assert report.scanner_findings[0].kind == "insecure_pattern"


def test_merge_conflicts_short_circuit_scanner_parsing() -> None:
    request = CodeReviewRequest(
        unified_diff=_diff(added="<<<<<<< HEAD"),
        scanner_reports=(ScannerReport(tool_name="Semgrep", sarif="not-json"),),
    )

    report = DiffReviewAnalyzer().review(request, CATALOG, MAPPINGS)

    assert report.status == "merge_conflict"
    assert report.merge_conflicts
    assert report.scanner_errors == ()


def test_catalog_license_policy_and_requirement_criteria_apply_to_changed_manifest() -> None:
    diff = _diff("package-lock.json", added='"package": "new-version"')
    dependency = DependencyArtifact(
        package_name="restricted-package",
        version="2.1.0",
        license_expression="GPL-3.0-only",
        vulnerability_scan_complete=True,
        source_path="package-lock.json",
        evidence_ref="sha256:dependency-evidence",
    )
    criteria = (
        DependencyAcceptanceCriterion(
            requirement_id="REQ-014",
            acceptance_criterion="Only MIT-licensed packages are accepted.",
            check="allowed_license",
            evidence_ref="REQ-014:criteria:1",
            package_name="restricted-package",
            allowed_licenses=("MIT",),
        ),
        DependencyAcceptanceCriterion(
            requirement_id="REQ-014",
            acceptance_criterion="No known dependency vulnerabilities.",
            check="no_known_vulnerabilities",
            evidence_ref="REQ-014:criteria:2",
            package_name="restricted-package",
        ),
    )

    report = DiffReviewAnalyzer().review(
        CodeReviewRequest(
            unified_diff=diff,
            dependencies=(dependency,),
            acceptance_criteria=criteria,
            proprietary_code=True,
        ),
        CATALOG,
        MAPPINGS,
    )

    assert report.license_audit_status == "complete"
    assert report.license_findings[0].status == "blocked"
    assert report.license_findings[0].control_id == "CTRL-CUSTOM-004"
    assert [item.status for item in report.dependency_evaluations] == ["fail", "pass"]
    assert all(item.control_id == "CTRL-SSDF-004" for item in report.dependency_evaluations)


def test_sonar_metric_regressions_and_performance_blind_spots_are_reported() -> None:
    sonar = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SonarQube"}},
                "results": [],
                "properties": {
                    "sonar.metrics": {
                        "bugs": "1",
                        "code_smells": "4",
                        "coverage": "85",
                        "duplicated_lines_density": "2",
                    }
                },
            }
        ],
    }
    request = CodeReviewRequest(
        unified_diff=_diff(added="for row in rows: database.execute(query)"),
        scanner_reports=(ScannerReport(tool_name="SonarQube", sarif=sonar),),
        sonar_baseline=SonarMetrics(
            bugs=0,
            code_smells=2,
            coverage=90,
            duplicated_lines_density=0,
            evidence_ref="sha256:base-sonar-snapshot",
        ),
    )

    report = DiffReviewAnalyzer().review(request, CATALOG, MAPPINGS)

    assert {item.metric for item in report.tech_debt_flags} == {
        "bugs",
        "code_smells",
        "coverage",
        "duplicated_lines_density",
    }
    assert all(item.control_id == "CTRL-CUSTOM-010" for item in report.tech_debt_flags)
    assert all(
        item.baseline_evidence_ref == "sha256:base-sonar-snapshot"
        for item in report.tech_debt_flags
    )
    assert report.performance_blind_spots[0].line == 1
    assert report.performance_blind_spots[0].control_id == "CTRL-CUSTOM-011"


class _NeverRunCouncil:
    workers: dict[str, object] = {}

    def run(self, request: object) -> CouncilOutcome:
        raise AssertionError(f"conflicted diff reached hybrid council: {request}")


class _BlockingReviewGate:
    def prepare_for_council(
        self,
        data_blocks: tuple[UntrustedDataBlock, ...],
        model_ids: tuple[str, ...],
    ) -> PreparedReviewPayload:
        del data_blocks, model_ids
        return PreparedReviewPayload(
            classification="uncertain",
            redaction_applied=False,
            approved_for_council=False,
            evidence_ref="sha256:blocked-egress-decision",
        )


def test_conflicted_diff_does_not_enter_hybrid_workflow() -> None:
    workflow = DiffReviewWorkflow(
        DiffReviewAnalyzer(),
        cast(HybridCouncil, _NeverRunCouncil()),
    )

    execution = workflow.review(
        CodeReviewRequest(unified_diff=_diff(added="<<<<<<< HEAD")),
        CATALOG,
        MAPPINGS,
    )

    assert execution.council_outcome is None
    assert execution.human_review_required


def test_unapproved_payload_is_not_sent_to_the_hybrid_council() -> None:
    workflow = DiffReviewWorkflow(
        DiffReviewAnalyzer(),
        cast(HybridCouncil, _NeverRunCouncil()),
        _BlockingReviewGate(),
    )

    execution = workflow.review(
        CodeReviewRequest(unified_diff=_diff()),
        CATALOG,
        MAPPINGS,
    )

    assert execution.council_outcome is None
    assert execution.payload_blocked
    assert execution.payload_classification == "uncertain"
    assert execution.human_review_required


def test_sensitive_payload_requires_private_route() -> None:
    block = UntrustedDataBlock(source_ref="diff:src/service.py", content="changed")

    try:
        PreparedReviewPayload(
            classification="sensitive",
            data_blocks=(block,),
            redaction_applied=True,
            approved_for_council=True,
            model_route="approved_managed",
            evidence_ref="sha256:egress-decision",
        )
    except ValueError as error:
        assert "private model route" in str(error)
    else:
        raise AssertionError("sensitive content was approved for a managed model route")


def test_default_gate_redacts_sensitive_text_and_requires_private_models() -> None:
    gate = LocalPrivateReviewPayloadGate()
    block = UntrustedDataBlock(
        source_ref="diff:src/service.py",
        content='token = "fixture-token-value"\ncontact = "reviewer@example.test"',
    )

    private = gate.prepare_for_council((block,), ("local/reviewer",))
    managed = gate.prepare_for_council((block,), ("managed/reviewer",))

    assert private.approved_for_council
    assert private.classification == "uncertain"
    assert private.model_route == "private"
    assert "fixture-token-value" not in private.data_blocks[0].content
    assert "reviewer@example.test" not in private.data_blocks[0].content
    assert not managed.approved_for_council
    assert managed.data_blocks == ()


def test_hybrid_workflow_challenges_and_patches_under_high_severity_limit(tmp_path: Path) -> None:
    llm = ScriptedFakeLLM(
        {
            "author": [
                {
                    "agent_id": "author",
                    "summary": "Initial review.",
                    "recommendation": "Needs work",
                    "quality_score": 0.4,
                },
                {
                    "agent_id": "author",
                    "summary": "Patch applied.",
                    "recommendation": "Ready",
                    "quality_score": 0.7,
                },
                {
                    "agent_id": "author",
                    "summary": "Updated review.",
                    "recommendation": "Ready",
                    "quality_score": 0.95,
                },
            ],
            "reviewer": [
                {
                    "agent_id": "reviewer",
                    "summary": "Challenge.",
                    "shortcomings": ["Add regression coverage."],
                    "patch_requests": ["Add a regression test."],
                },
                {"agent_id": "reviewer", "summary": "No remaining issues."},
            ],
        }
    )
    store = Tier0SQLiteStore(str(tmp_path / "diff-review.sqlite"))
    store.create_schema()
    blackboard = CouncilBlackboard(
        store,
        CouncilPrincipal(council_id="diff-review", agent_id="council-runner"),
    )
    workers = tuple(
        WorkerAgent(
            WorkerConfig(
                agent_id=agent_id,
                role=f"{agent_id} role",
                model=f"local/{agent_id}",
                prompt_variant=f"{agent_id} prompt",
            ),
            llm,
        )
        for agent_id in ("author", "reviewer")
    )
    council = HybridCouncil(
        "diff-review",
        workers,
        blackboard,
        analysis_agent_id="author",
        challenge_agent_id="reviewer",
    )
    workflow = DiffReviewWorkflow(
        DiffReviewAnalyzer(),
        council,
        limits=OrchestrationLimits(),
    )
    high_finding = _sarif()

    execution = workflow.review(
        CodeReviewRequest(
            unified_diff=_diff(),
            scanner_reports=(ScannerReport(tool_name="Semgrep", sarif=high_finding),),
        ),
        CATALOG,
        MAPPINGS,
    )

    assert execution.max_rounds_applied == 5
    assert execution.council_outcome is not None
    assert execution.council_outcome.rounds_completed == 2
    assert execution.payload_classification == "uncertain"
    assert [prompt.phase for prompt in llm.requests] == [
        "analysis",
        "challenge",
        "patch",
        "analysis",
        "challenge",
    ]
