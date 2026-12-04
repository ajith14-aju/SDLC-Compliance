"""Scanner adapter command and SARIF contract tests. @req REQ-004"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from app.scanners.osv_scanner import OsvScanner
from app.scanners.semgrep import SemgrepScanner
from app.scanners.trivy import TrivyScanner

FIXTURES = Path(__file__).parent / "fixtures"


def _semgrep_fixture() -> str:
    return (FIXTURES / "semgrep.sarif").read_text(encoding="utf-8")


def test_semgrep_adapter_uses_explicit_catalog_rules_and_returns_sarif(
    tmp_path: Path, monkeypatch
) -> None:
    config = tmp_path / "catalog-rules.yaml"
    config.write_text("rules: []", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):
        del kwargs
        calls.append(command)
        report_path = Path(command[command.index("--output") + 1])
        report_path.write_text(_semgrep_fixture(), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("app.scanners._adapter_utils.subprocess.run", fake_run)
    report = SemgrepScanner(config, temp_root=tmp_path / "temp").scan(tmp_path, "base", "head")

    assert calls[0][calls[0].index("--config") + 1] == str(config.resolve())
    assert "--sarif" in calls[0]
    assert report["version"] == "2.1.0"


def test_trivy_adapter_runs_filesystem_and_container_scans(tmp_path: Path, monkeypatch) -> None:
    calls: list[list[str]] = []
    fixture = json.loads((FIXTURES / "trivy.sarif").read_text(encoding="utf-8"))

    def fake_run(command, **kwargs):
        del kwargs
        calls.append(command)
        output_path = Path(command[command.index("--output") + 1])
        output_path.write_text(json.dumps(fixture), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr("app.scanners._adapter_utils.subprocess.run", fake_run)
    report = TrivyScanner(
        temp_root=tmp_path / "temp",
        image="ghcr.io/example/service@sha256:" + "a" * 64,
    ).scan(tmp_path, "base", "head")

    assert [command[1] for command in calls] == ["fs", "image"]
    assert all("license" in command[command.index("--scanners") + 1] for command in calls)
    assert len(report["runs"]) == 2


def test_trivy_rejects_mutable_container_tags() -> None:
    with pytest.raises(ValueError, match="pinned by SHA-256 digest"):
        TrivyScanner(image="ghcr.io/example/service:latest")


def test_osv_scanner_adapter_validates_native_sarif(tmp_path: Path, monkeypatch) -> None:
    report_text = (FIXTURES / "osv-scanner.sarif").read_text(encoding="utf-8")

    def fake_run(command, **kwargs):
        del kwargs
        assert command[1:4] == ["scan", "--format", "sarif"]
        return subprocess.CompletedProcess(command, 0, stdout=report_text, stderr="")

    monkeypatch.setattr("app.scanners.osv_scanner.subprocess.run", fake_run)
    report = OsvScanner().scan(tmp_path, "base", "head")

    assert report["version"] == "2.1.0"
