"""SARIF ingestion and egress boundary tests. @req REQ-004"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.catalog.control_models import Control
from app.catalog.loader import load_catalog
from app.ledger.hashchain import JsonlLedger
from app.ledger.signing import LocalDevSigner
from app.orchestrator.scanner_gate import run_sarif_gate
from app.policy.base import Decision
from app.runtime.clock import Clock
from app.runtime.store import FileStore
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.ingest import ScannerReport, ingest_sarif_reports
from app.scanners.normalize import Finding, PrioritizationContext

ROOT = Path(__file__).resolve().parents[2]
CATALOG_ROOT = ROOT / "catalog"
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def scanner_configuration() -> tuple[ScannerControlMappings, dict[str, Control]]:
    catalog = load_catalog(CATALOG_ROOT)
    controls = {control.control_id: control for control in (*catalog.promoted, *catalog.drafts)}
    mappings = ScannerControlMappings.from_yaml(CATALOG_ROOT / "scanner-mappings.yaml")
    assert set(mappings.rules.values()) <= set(controls)
    return mappings, controls


def _fixture_report(tool_name: str, fixture_name: str) -> ScannerReport:
    sarif = json.loads((FIXTURES / fixture_name).read_text(encoding="utf-8"))
    return ScannerReport(tool_name=tool_name, sarif=sarif)


class FixtureClock(Clock):
    """Provide deterministic timestamps for scanner gate evidence."""

    def now(self) -> datetime:
        return datetime(2026, 12, 2, tzinfo=UTC)


class ControlEnforcementPolicy:
    """Apply the validated control's configured enforcement in pipeline tests."""

    def decide(self, finding: Finding, control: Control) -> Decision:
        assert finding.control_id == control.control_id
        return control.enforcement


def test_golden_reports_normalize_and_cross_tool_duplicates_merge(
    scanner_configuration: tuple[ScannerControlMappings, dict[str, Control]],
) -> None:
    mappings, controls = scanner_configuration
    result = ingest_sarif_reports(
        [
            _fixture_report("gitleaks", "gitleaks-secret.sarif"),
            _fixture_report("semgrep", "semgrep.sarif"),
            _fixture_report("CodeQL", "codeql.sarif"),
            _fixture_report("SonarQube", "sonarqube.sarif"),
            _fixture_report("ZAP", "zap.sarif"),
            _fixture_report("Nuclei", "nuclei.sarif"),
            _fixture_report("Trivy", "trivy.sarif"),
        ],
        mappings,
        controls,
    )

    assert result.errors == ()
    assert len(result.raw_sarif_reports) == 7
    assert len(result.raw_results) == 7
    assert len(result.findings) == 4
    duplicate = next(
        finding for finding in result.findings if finding.control_id == "CTRL-CUSTOM-002"
    )
    assert duplicate.file == "src/unsafe.py"
    assert duplicate.line == 23
    assert duplicate.tools == ("CodeQL", "Semgrep", "SonarQube")
    assert len(duplicate.evidence_refs) == 3
    assert duplicate.severity == "high"
    dast_duplicate = next(
        finding for finding in result.findings if finding.control_id == "CTRL-SSDF-005"
    )
    assert dast_duplicate.file == (
        "https://staging.example.test/login?token=query-secret-not-to-egress"
    )
    assert dast_duplicate.line is None
    assert dast_duplicate.tools == ("Nuclei", "ZAP")
    assert len(dast_duplicate.evidence_refs) == 2
    trivy = next(finding for finding in result.findings if finding.tool == "Trivy")
    assert trivy.exploit_known is True
    assert trivy.risk_score == 10.0
    assert result.summary.finding_count == 4


def test_unmapped_rule_is_retained_as_warning(
    scanner_configuration: tuple[ScannerControlMappings, dict[str, Control]],
) -> None:
    mappings, controls = scanner_configuration
    result = ingest_sarif_reports(
        [
            ScannerReport(
                tool_name="unknown-tool",
                sarif={
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "unknown-tool"}},
                            "results": [{"ruleId": "unknown-rule", "level": "error"}],
                        }
                    ],
                },
            )
        ],
        mappings,
        controls,
    )

    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.control_id == "unmapped"
    assert finding.level == "warn"
    assert finding.enforcement == "warn"
    assert finding.evidence_ref == result.raw_results[0].evidence_ref


def test_invalid_reports_and_results_are_reported_without_aborting_batch(
    scanner_configuration: tuple[ScannerControlMappings, dict[str, Control]],
) -> None:
    mappings, controls = scanner_configuration
    result = ingest_sarif_reports(
        [
            ScannerReport(tool_name="bad-json", sarif="{not json"),
            ScannerReport(
                tool_name="malformed",
                sarif={
                    "version": "2.1.0",
                    "runs": [
                        {
                            "results": [
                                {
                                    "ruleId": "bad-location",
                                    "locations": [{"physicalLocation": "invalid"}],
                                }
                            ]
                        }
                    ],
                },
            ),
            _fixture_report("semgrep", "semgrep.sarif"),
        ],
        mappings,
        controls,
    )

    assert [error.code for error in result.errors] == ["invalid_sarif", "invalid_result"]
    assert len(result.findings) == 1
    assert result.findings[0].control_id == "CTRL-CUSTOM-002"


def test_customer_egress_contains_sarif_and_summary_but_not_source_or_raw_properties(
    scanner_configuration: tuple[ScannerControlMappings, dict[str, Control]],
) -> None:
    mappings, controls = scanner_configuration
    result = ingest_sarif_reports(
        [
            _fixture_report("semgrep", "semgrep.sarif"),
            _fixture_report("ZAP", "zap.sarif"),
        ],
        mappings,
        controls,
        context=PrioritizationContext(exposure="production"),
    )
    egress = result.customer_egress_bundle()
    serialized = json.dumps(egress.model_dump(mode="json"))
    default_serialization = json.dumps(result.model_dump(mode="json"))

    assert "eval(untrusted_value)" not in serialized
    assert "Unsafe dynamic execution" not in serialized
    assert "security-severity" not in serialized
    assert "zap-session-cookie-not-to-egress" not in serialized
    assert "sensitive staging response" not in serialized
    assert "query-secret-not-to-egress" not in serialized
    assert "eval(untrusted_value)" not in json.dumps(egress.summary.model_dump(mode="json"))
    assert "eval(untrusted_value)" not in default_serialization
    assert "src/unsafe.py" not in default_serialization
    assert "zap-session-cookie-not-to-egress" not in serialized
    assert "sensitive staging response" not in serialized
    assert egress.summary.finding_count == 2
    assert len(egress.sarif_reports) == 2


def test_golden_reports_run_through_ci_gate_and_signed_evidence(
    tmp_path: Path,
) -> None:
    reports = (
        _fixture_report("gitleaks", "gitleaks-secret.sarif"),
        _fixture_report("semgrep", "semgrep.sarif"),
        _fixture_report("Trivy", "trivy.sarif"),
        _fixture_report("osv-scanner", "osv-scanner.sarif"),
    )
    state_dir = tmp_path / ".sdlc"
    ledger = JsonlLedger(
        state_dir / "ledger.jsonl",
        LocalDevSigner(state_dir / "local-dev-ed25519.json"),
    )

    result = run_sarif_gate(
        reports,
        catalog_root=CATALOG_ROOT,
        mapping_path=CATALOG_ROOT / "scanner-mappings.yaml",
        policy=ControlEnforcementPolicy(),
        ledger=ledger,
        store=FileStore(state_dir / "runs"),
        clock=FixtureClock(),
        mode="ci",
        exposure="production",
    )

    assert result.authority == "authoritative"
    assert result.authority_label == "AUTHORITATIVE - CI GATE"
    assert result.decision == "warn"
    assert result.exit_code == 0
    assert len(result.findings) == 4
    assert {tool for finding in result.findings for tool in finding.tools} == {
        "gitleaks",
        "Semgrep",
        "Trivy",
        "osv-scanner",
    }
    assert ledger.verify() == len(result.findings) + 1
    stored_report = next((state_dir / "runs").glob("*.json")).read_text(encoding="utf-8")
    assert "Potential secret detected" not in stored_report
    assert "eval(untrusted_value)" not in stored_report


def test_local_policy_block_is_only_advisory(
    tmp_path: Path,
) -> None:
    class BlockingPolicy:
        def decide(self, finding: Finding, control: Control) -> Decision:
            del finding, control
            return "block"

    state_dir = tmp_path / ".sdlc"
    result = run_sarif_gate(
        (_fixture_report("semgrep", "semgrep.sarif"),),
        catalog_root=CATALOG_ROOT,
        mapping_path=CATALOG_ROOT / "scanner-mappings.yaml",
        policy=BlockingPolicy(),
        ledger=JsonlLedger(
            state_dir / "ledger.jsonl",
            LocalDevSigner(state_dir / "local-dev-ed25519.json"),
        ),
        store=FileStore(state_dir / "runs"),
        clock=FixtureClock(),
        mode="local",
    )

    assert result.decision == "warn"
    assert result.exit_code == 0
    assert result.finding_decisions == ("warn",)


def test_ci_policy_block_is_authoritative(
    tmp_path: Path,
) -> None:
    class BlockingPolicy:
        def decide(self, finding: Finding, control: Control) -> Decision:
            del finding, control
            return "block"

    state_dir = tmp_path / ".sdlc"
    result = run_sarif_gate(
        (_fixture_report("semgrep", "semgrep.sarif"),),
        catalog_root=CATALOG_ROOT,
        mapping_path=CATALOG_ROOT / "scanner-mappings.yaml",
        policy=BlockingPolicy(),
        ledger=JsonlLedger(
            state_dir / "ledger.jsonl",
            LocalDevSigner(state_dir / "local-dev-ed25519.json"),
        ),
        store=FileStore(state_dir / "runs"),
        clock=FixtureClock(),
        mode="ci",
    )

    assert result.authority == "authoritative"
    assert result.decision == "block"
    assert result.exit_code == 1
