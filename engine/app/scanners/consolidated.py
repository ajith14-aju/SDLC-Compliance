"""Consolidated, evidence-preserving SAST/DAST/SCA/secrets review."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.scanners.ingest import IngestionError, SarifIngestionResult, WarningGroup
from app.scanners.normalize import NormalizedFinding

SecuritySignalCategory = Literal["sast", "dast", "sca", "secrets", "other"]


class ConsolidatedSecurityView(BaseModel):
    """Deduplicated security overview; grouping never removes underlying evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    findings_by_category: dict[SecuritySignalCategory, tuple[NormalizedFinding, ...]]
    warning_groups: tuple[WarningGroup, ...]
    errors: tuple[IngestionError, ...]
    report_evidence_refs: tuple[str, ...]
    raw_result_count: int = Field(ge=0)
    unique_finding_count: int = Field(ge=0)
    duplicate_alerts_collapsed: int = Field(ge=0)
    open_critical_defect_count: int = Field(ge=0)
    evidence_complete: bool

    @field_validator("report_evidence_refs")
    @classmethod
    def validate_report_evidence_refs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Require content-addressed references for every retained scanner report."""
        if any(re.fullmatch(r"sha256:[0-9a-f]{64}", ref) is None for ref in value):
            raise ValueError("security report evidence references must be SHA-256 references")
        return value


def consolidate_security_findings(
    ingestion: SarifIngestionResult,
    *,
    closed_fingerprints: Sequence[str] = (),
) -> ConsolidatedSecurityView:
    """Group validated scanner findings while retaining every finding and evidence ref."""
    closed = set(closed_fingerprints)
    categories: dict[SecuritySignalCategory, list[NormalizedFinding]] = {
        "sast": [],
        "dast": [],
        "sca": [],
        "secrets": [],
        "other": [],
    }
    for finding in ingestion.findings:
        finding_categories = {_classify_tool(tool) for tool in finding.tools}
        if not finding_categories:
            finding_categories.add("other")
        for category in finding_categories:
            categories[category].append(finding)
    ordered = {
        category: tuple(
            sorted(
                findings,
                key=lambda finding: (
                    _severity_order(finding.severity),
                    finding.control_id,
                    finding.file or "",
                    finding.line or 0,
                    finding.fingerprint,
                ),
            )
        )
        for category, findings in categories.items()
    }
    open_critical = sum(
        finding.severity == "critical" and finding.fingerprint not in closed
        for finding in ingestion.findings
    )
    raw_result_count = len(ingestion.raw_results)
    unique_count = len(ingestion.findings)
    report_refs = tuple(report.evidence_ref for report in ingestion.raw_sarif_reports)
    return ConsolidatedSecurityView(
        findings_by_category=ordered,
        warning_groups=ingestion.groups,
        errors=ingestion.errors,
        report_evidence_refs=report_refs,
        raw_result_count=raw_result_count,
        unique_finding_count=unique_count,
        duplicate_alerts_collapsed=max(0, raw_result_count - unique_count),
        open_critical_defect_count=open_critical,
        evidence_complete=bool(report_refs)
        and not ingestion.errors
        and all(finding.evidence_ref and finding.evidence_refs for finding in ingestion.findings),
    )


def _classify_tool(tool: str) -> SecuritySignalCategory:
    normalized = tool.casefold().replace("-", "").replace("_", "").replace(" ", "")
    if normalized in {"gitleaks", "trufflehog", "detectsecrets", "nosecrets"}:
        return "secrets"
    if normalized in {"zap", "owaspzap", "nuclei", "burpsuite", "burp"}:
        return "dast"
    if normalized in {"trivy", "osvscanner", "dependabot", "safety", "pipaudit"}:
        return "sca"
    if normalized in {"semgrep", "codeql", "sonarqube", "bandit", "pylint"}:
        return "sast"
    return "other"


def _severity_order(severity: str) -> int:
    return {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4,
    }.get(severity, 5)
