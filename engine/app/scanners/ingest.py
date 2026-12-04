"""SARIF ingestion, error reporting, evidence retention, and customer-side egress. @req REQ-004"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.catalog.control_models import Control
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.normalize import (
    NormalizedFinding,
    PrioritizationContext,
    RiskPrioritizer,
    deduplicate_findings,
    normalize_sarif_result,
)
from app.scanners.sarif_models import (
    SarifError,
    SarifResult,
    SarifTool,
    parse_sarif,
    result_rule_id,
)


class ScannerReport(BaseModel):
    """Untrusted scanner output presented to the local ingestion boundary."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    tool_name: str = Field(min_length=1, max_length=200)
    sarif: object


class IngestionError(BaseModel):
    """Sanitized, machine-readable failure associated with one report or result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str
    code: Literal["invalid_sarif", "invalid_result", "invalid_mapping_target"]
    message: str
    result_index: int | None = None


class RawSarifReport(BaseModel):
    """Customer-side evidence artifact containing the original raw SARIF document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_ref: str
    tool_name: str
    payload: dict[str, Any]


class RawSarifResult(BaseModel):
    """Customer-side raw result payload addressable by a finding evidence reference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_ref: str
    report_ref: str
    tool_name: str
    payload: dict[str, Any]


class WarningGroup(BaseModel):
    """A group of similar normalized warnings for concise reporting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: str
    control_id: str
    finding_fingerprints: tuple[str, ...]
    count: int = Field(ge=1)
    max_risk_score: float = Field(ge=0, le=10)


class FindingSummary(BaseModel):
    """Egress-safe finding summary that does not contain source content or paths."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str
    severity: str
    level: str
    risk_score: float
    evidence_ref: str


class ScanSummary(BaseModel):
    """Aggregate summary suitable for customer-approved egress."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    finding_count: int = Field(ge=0)
    by_severity: dict[str, int]
    by_control: dict[str, int]
    warning_group_count: int = Field(ge=0)
    findings: tuple[FindingSummary, ...]


class CustomerSideEgressBundle(BaseModel):
    """The only outbound scan payload: sanitized SARIF plus non-source summaries."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sarif_reports: tuple[dict[str, Any], ...]
    summary: ScanSummary


class SarifIngestionResult(BaseModel):
    """Local scan result; raw evidence and path-bearing findings are never serialized."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    findings: tuple[NormalizedFinding, ...] = Field(exclude=True)
    groups: tuple[WarningGroup, ...]
    errors: tuple[IngestionError, ...]
    raw_sarif_reports: tuple[RawSarifReport, ...] = Field(exclude=True)
    raw_results: tuple[RawSarifResult, ...] = Field(exclude=True)
    summary: ScanSummary

    def customer_egress_bundle(self) -> CustomerSideEgressBundle:
        """Create an egress payload without source snippets, tool properties, or raw results."""
        return CustomerSideEgressBundle(
            sarif_reports=tuple(
                _sanitize_sarif(report.payload) for report in self.raw_sarif_reports
            ),
            summary=self.summary,
        )


def ingest_sarif_reports(
    reports: Sequence[ScannerReport],
    mappings: ScannerControlMappings,
    controls: Mapping[str, Control],
    *,
    context: PrioritizationContext | None = None,
    prioritizer: RiskPrioritizer | None = None,
) -> SarifIngestionResult:
    """Parse, normalize, map, prioritize, merge, and retain every valid SARIF result."""
    run_context = context or PrioritizationContext()
    errors: list[IngestionError] = []
    raw_reports: list[RawSarifReport] = []
    raw_results: list[RawSarifResult] = []
    normalized_findings: list[NormalizedFinding] = []

    for scanner_report in reports:
        raw_document = _decode_json(scanner_report.sarif)
        if not isinstance(raw_document, dict):
            errors.append(
                _error(
                    scanner_report.tool_name,
                    "invalid_sarif",
                    "SARIF report must be a JSON object.",
                )
            )
            continue
        try:
            document = parse_sarif(raw_document)
            canonical_report = rfc8785.dumps(raw_document)
        except (SarifError, TypeError, ValueError):
            errors.append(
                _error(
                    scanner_report.tool_name,
                    "invalid_sarif",
                    "SARIF report could not be parsed as version 2.1.0.",
                )
            )
            continue

        report_ref = _sha256(canonical_report)
        raw_reports.append(
            RawSarifReport(
                evidence_ref=report_ref,
                tool_name=scanner_report.tool_name,
                payload=raw_document,
            )
        )
        for run in document.runs:
            effective_tool = _effective_tool_name(run.tool, scanner_report.tool_name)
            for result_index, raw_result in enumerate(run.results):
                if not isinstance(raw_result, dict):
                    errors.append(
                        _error(
                            effective_tool,
                            "invalid_result",
                            "SARIF result must be a JSON object.",
                            result_index,
                        )
                    )
                    continue
                try:
                    result = SarifResult.model_validate(raw_result)
                    result_bytes = rfc8785.dumps(raw_result)
                except (ValidationError, TypeError, ValueError):
                    errors.append(
                        _error(
                            effective_tool,
                            "invalid_result",
                            "SARIF result did not match the supported result shape.",
                            result_index,
                        )
                    )
                    continue
                rule_id = result_rule_id(result, run.tool)
                target_control_id = mappings.resolve(effective_tool, rule_id)
                rule_metadata = next(
                    (rule for rule in run.tool.driver.rules if rule.rule_id == rule_id),
                    None,
                )
                if rule_metadata is not None and rule_metadata.properties:
                    result = result.model_copy(
                        update={
                            "properties": {
                                **rule_metadata.properties,
                                **result.properties,
                            }
                        }
                    )
                control = None if target_control_id is None else controls.get(target_control_id)
                if target_control_id is not None and control is None:
                    errors.append(
                        _error(
                            effective_tool,
                            "invalid_mapping_target",
                            "Rule mapping references a control absent from the loaded catalog.",
                            result_index,
                        )
                    )
                result_ref = _sha256(result_bytes)
                raw_results.append(
                    RawSarifResult(
                        evidence_ref=result_ref,
                        report_ref=report_ref,
                        tool_name=effective_tool,
                        payload=raw_result,
                    )
                )
                normalized_findings.append(
                    normalize_sarif_result(
                        tool_name=effective_tool,
                        result=result,
                        rule_id=rule_id,
                        control=control,
                        evidence_ref=result_ref,
                        raw_report_ref=report_ref,
                        context=run_context,
                        prioritizer=prioritizer,
                    )
                )

    findings = deduplicate_findings(normalized_findings)
    groups = _group_findings(findings)
    summary = _summary(findings, len(groups))
    return SarifIngestionResult(
        findings=findings,
        groups=groups,
        errors=tuple(errors),
        raw_sarif_reports=tuple(raw_reports),
        raw_results=tuple(raw_results),
        summary=summary,
    )


def _decode_json(value: object) -> object:
    if isinstance(value, bytes):
        try:
            return json.loads(value)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return None
    return value


def _effective_tool_name(tool: SarifTool, fallback: str) -> str:
    return tool.driver.name if tool.driver.name != "unknown-tool" else fallback


def _error(
    tool_name: str,
    code: Literal["invalid_sarif", "invalid_result", "invalid_mapping_target"],
    message: str,
    result_index: int | None = None,
) -> IngestionError:
    return IngestionError(
        tool_name=tool_name,
        code=code,
        message=message,
        result_index=result_index,
    )


def _group_findings(findings: Sequence[NormalizedFinding]) -> tuple[WarningGroup, ...]:
    grouped: dict[str, list[NormalizedFinding]] = {}
    for finding in findings:
        grouped.setdefault(finding.similar_group_id, []).append(finding)
    return tuple(
        sorted(
            (
                WarningGroup(
                    group_id=group_id,
                    control_id=items[0].control_id,
                    finding_fingerprints=tuple(sorted({item.fingerprint for item in items})),
                    count=len(items),
                    max_risk_score=max(item.risk_score for item in items),
                )
                for group_id, items in grouped.items()
            ),
            key=lambda group: (-group.max_risk_score, group.group_id),
        )
    )


def _summary(findings: Sequence[NormalizedFinding], group_count: int) -> ScanSummary:
    severity_counts = Counter(finding.severity for finding in findings)
    control_counts = Counter(finding.control_id for finding in findings)
    summaries = tuple(
        FindingSummary(
            control_id=finding.control_id,
            severity=finding.severity,
            level=finding.level,
            risk_score=finding.risk_score,
            evidence_ref=finding.evidence_ref,
        )
        for finding in findings
    )
    return ScanSummary(
        finding_count=len(findings),
        by_severity=dict(sorted(severity_counts.items())),
        by_control=dict(sorted(control_counts.items())),
        warning_group_count=group_count,
        findings=summaries,
    )


_EGRESS_DROP_KEYS = {
    "attack",
    "artifactcontents",
    "attachments",
    "contents",
    "payload",
    "properties",
    "request",
    "requests",
    "response",
    "responses",
    "snippet",
    "source",
    "sourcecode",
    "webrequest",
    "webresponse",
}


def _sanitize_sarif(value: Any) -> dict[str, Any]:
    sanitized = _sanitize_value(value)
    if not isinstance(sanitized, dict):
        raise ValueError("sanitized SARIF root must remain an object")
    return sanitized


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            normalized_key = key.casefold()
            if normalized_key in _EGRESS_DROP_KEYS:
                continue
            if normalized_key == "uri" and isinstance(item, str):
                clean[key] = _sanitize_uri(item)
                continue
            if normalized_key == "message":
                clean[key] = {"text": "Finding details omitted from customer-side summary."}
            else:
                clean[key] = _sanitize_value(item)
        return clean
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    return value


def _sanitize_uri(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    try:
        hostname = parsed.hostname
    except ValueError:
        return ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    if parsed.scheme.casefold() not in {"http", "https"} or hostname is None:
        return value
    host = f"[{hostname}]" if ":" in hostname else hostname
    authority = host if port is None else f"{host}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path, "", ""))


def _sha256(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()
