"""Focused tests for heavier scanner adapters and DAST target controls. @req REQ-004"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from app.scanners.dast_targets import (
    DastTargetError,
    prepare_zap_plan,
    validate_dast_target,
)
from app.scanners.sonarqube import (
    SonarQubeAdapterError,
    branch_project_key,
    sonarqube_snapshot_to_sarif,
    stale_branch_project_keys,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_sonarqube_api_snapshot_adapts_issues_and_metrics_to_sarif() -> None:
    report = sonarqube_snapshot_to_sarif(
        "sample_sdlc_main",
        {
            "issues": [
                {
                    "key": "sample-issue-1",
                    "rule": "python:S2076",
                    "severity": "MAJOR",
                    "type": "VULNERABILITY",
                    "component": "sample_sdlc_main:moduleKey:src/unsafe.py",
                    "line": 23,
                    "message": "Unsafe dynamic execution",
                }
            ]
        },
        {
            "component": {
                "measures": [
                    {"metric": "bugs", "value": "0"},
                    {"metric": "vulnerabilities", "value": "1"},
                    {"metric": "code_smells", "value": "2"},
                    {"metric": "coverage", "value": "84.0"},
                ]
            }
        },
        "2026.5",
    )
    expected = json.loads((FIXTURES / "sonarqube.sarif").read_text(encoding="utf-8"))

    assert report == expected


def test_sonarqube_adapter_rejects_malformed_api_payloads() -> None:
    with pytest.raises(SonarQubeAdapterError, match="issues array"):
        sonarqube_snapshot_to_sarif(
            "project",
            {},
            {"component": {"measures": []}},
            "2026.5",
        )


def test_sonarqube_adapter_rejects_unverified_server_version() -> None:
    with pytest.raises(SonarQubeAdapterError, match="2026.5 server API"):
        sonarqube_snapshot_to_sarif(
            "project",
            {"issues": []},
            {"component": {"measures": []}},
            "2026.4.0",
        )


def test_sonarqube_project_keys_isolate_main_branch_and_pull_requests() -> None:
    main_key = branch_project_key("sample", "main")
    feature_key = branch_project_key("sample", "feature/auth")
    first_pr_key = branch_project_key("sample", "feature/auth", "12")
    second_pr_key = branch_project_key("sample", "feature/auth", "13")

    assert main_key == "sample_sdlc_main"
    assert feature_key.startswith("sample_sdlc_branch_feature_auth_")
    assert first_pr_key.startswith("sample_sdlc_pr_12_feature_auth_")
    assert first_pr_key != second_pr_key
    assert feature_key != main_key


def test_sonarqube_snapshot_fetch_paginates_issues_and_records_server_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.scanners import sonarqube

    calls: list[tuple[str, dict[str, str]]] = []

    def fake_get(base_url: str, token: str, endpoint: str, parameters: dict[str, str]):
        assert base_url == "https://sonar.example.test"
        assert token == "test-token"
        calls.append((endpoint, parameters))
        if endpoint == "issues/search":
            page = parameters["p"]
            return {
                "issues": [{"key": f"issue-{page}"}],
                "paging": {"total": 2},
            }
        return {"component": {"measures": []}}

    monkeypatch.setattr(sonarqube, "_api_get", fake_get)
    monkeypatch.setattr(sonarqube, "_api_get_text", lambda *_args: "2026.5.1.12345")

    snapshot = sonarqube.fetch_project_snapshot(
        "https://sonar.example.test",
        "test-token",
        "sample_sdlc_main",
    )

    assert [parameters["p"] for endpoint, parameters in calls if endpoint == "issues/search"] == [
        "1",
        "2",
    ]
    assert snapshot["serverVersion"] == "2026.5.1.12345"
    assert len(snapshot["issues"]["issues"]) == 2
    measures_call = next(
        parameters for endpoint, parameters in calls if endpoint == "measures/component"
    )
    assert "vulnerabilities" in measures_call["metricKeys"]


def test_sonarqube_cleanup_selects_only_old_generated_non_main_projects() -> None:
    cutoff = datetime(2026, 12, 1, tzinfo=UTC)
    projects = [
        {"key": "sample_sdlc_main", "lastAnalysisDate": "2026-01-01T00:00:00+00:00"},
        {"key": "sample_sdlc_branch_old_123", "lastAnalysisDate": "2026-01-01T00:00:00Z"},
        {"key": "sample_sdlc_branch_recent_456", "lastAnalysisDate": "2026-12-01T00:00:00Z"},
        {"key": "sample_unrelated", "lastAnalysisDate": "2026-01-01T00:00:00Z"},
    ]

    assert stale_branch_project_keys(projects, "sample", cutoff) == ("sample_sdlc_branch_old_123",)


def test_dast_target_requires_an_exact_allowlisted_https_origin() -> None:
    target = "https://staging.example.test/login"
    assert validate_dast_target(target, "https://staging.example.test") == target

    with pytest.raises(DastTargetError, match="not allow-listed"):
        validate_dast_target(
            "https://staging.example.test.attacker.invalid/login",
            "https://staging.example.test",
        )
    with pytest.raises(DastTargetError, match="HTTPS"):
        validate_dast_target("http://staging.example.test/", "http://staging.example.test")


def test_zap_plan_requires_authenticated_in_scope_active_scan_and_adds_sarif_report() -> None:
    plan = """
env:
  contexts:
    - name: staging
      urls:
        - '^https://staging\\.example\\.test/.*$'
      authentication:
        method: form
        parameters: {}
      users:
        - name: scanner
          credentials:
            username: test-user
            password: test-password
jobs:
  - type: activeScan
    parameters:
      context: staging
      user: scanner
"""
    rendered = prepare_zap_plan(
        plan,
        "https://staging.example.test/login",
        "https://staging.example.test",
    )
    parsed = yaml.safe_load(rendered)

    report_job = parsed["jobs"][-1]
    assert report_job["type"] == "report"
    assert report_job["parameters"]["template"] == "sarif-json"
    assert report_job["sites"] == ["https://staging.example.test"]


def test_zap_plan_rejects_unallowlisted_scope_and_unauthenticated_jobs() -> None:
    plan = """
env:
  contexts:
    - name: staging
      urls:
        - '^https://attacker\\.invalid/.*$'
      authentication:
        method: form
      users:
        - name: scanner
jobs:
  - type: activeScan
    parameters:
      context: staging
      user: scanner
"""
    with pytest.raises(DastTargetError, match="not allow-listed"):
        prepare_zap_plan(
            plan,
            "https://staging.example.test/login",
            "https://staging.example.test",
        )


def test_zap_plan_rejects_active_scan_without_configured_authentication() -> None:
    plan = """
env:
  contexts:
    - name: staging
      urls:
        - '^https://staging\\.example\\.test/.*$'
      authentication:
        method: form
      users:
        - name: scanner
jobs:
  - type: activeScan
    parameters:
      context: staging
      user: unconfigured-user
"""
    with pytest.raises(DastTargetError, match="activeScan"):
        prepare_zap_plan(
            plan,
            "https://staging.example.test/login",
            "https://staging.example.test",
        )
