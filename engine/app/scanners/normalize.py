"""Evidence-preserving SARIF normalization. @req REQ-004"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

import rfc8785
from pydantic import BaseModel, ConfigDict, Field

from app.catalog.control_models import Control
from app.json_types import JsonObject
from app.scanners.dedupe import group_by_fingerprint
from app.scanners.sarif_models import SarifError, SarifResult

Authority = Literal["advisory", "authoritative"]
RunMode = Literal["local", "ci"]
FindingCategory = Literal["secret", "sca", "other"]
Exposure = Literal["development", "staging", "production"]
Reachability = Literal["reachable", "unreachable", "unknown"]
NormalizedLevel = Literal["error", "warn", "note", "none"]
NormalizedSeverity = Literal["critical", "high", "medium", "low", "info"]


@dataclass(frozen=True, slots=True)
class Finding:
    """Sanitized finding contract; never contains a secret value."""

    control_id: str
    category: FindingCategory
    stage: str
    severity: str
    file: str | None
    line: int | None
    evidence_ref: str
    tool: str
    fingerprint: str
    mode: RunMode
    authority: Authority

    def to_dict(self) -> JsonObject:
        """Return JSON-compatible finding fields."""
        return asdict(self)

    def evidence_payload(self) -> JsonObject:
        """Return the sanitized content addressed by evidence_ref."""
        return {
            "control_id": self.control_id,
            "category": self.category,
            "stage": self.stage,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "tool": self.tool,
        }


class PrioritizationContext(BaseModel):
    """Trusted run context used by deterministic finding prioritization."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    exposure: Exposure = "development"


class NormalizedFinding(BaseModel):
    """Catalog-mapped, content-addressed scanner result with deterministic risk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str
    rule_id: str
    level: NormalizedLevel
    enforcement: Literal["block", "warn", "info"]
    severity: NormalizedSeverity
    file: str | None = None
    line: int | None = Field(default=None, ge=1)
    summary: str = Field(min_length=1, max_length=1000)
    tool: str
    tools: tuple[str, ...]
    evidence_ref: str
    evidence_refs: tuple[str, ...]
    raw_report_ref: str
    raw_report_refs: tuple[str, ...]
    fingerprint: str
    similar_group_id: str
    reachability: Reachability
    exposure: Exposure
    exploit_known: bool
    risk_score: float = Field(ge=0, le=10)


class RiskPrioritizer:
    """Deterministic severity/reachability/exposure/known-exploit risk scoring."""

    _severity_score: Mapping[str, float] = {
        "critical": 7.0,
        "high": 5.5,
        "medium": 3.5,
        "low": 1.5,
        "info": 0.5,
    }

    def score(
        self,
        severity: NormalizedSeverity,
        reachability: Reachability,
        exposure: Exposure,
        exploit_known: bool,
    ) -> float:
        """Return a bounded 0-10 score; all weights are explicit and deterministic."""
        score = self._severity_score[severity]
        score += {"reachable": 1.5, "unknown": 0.0, "unreachable": -1.5}[reachability]
        score += {"production": 1.5, "staging": 1.0, "development": 0.0}[exposure]
        score += 2.0 if exploit_known else 0.0
        return round(min(10.0, max(0.0, score)), 2)


def normalize_sarif_result(
    *,
    tool_name: str,
    result: SarifResult,
    rule_id: str | None,
    control: Control | None,
    evidence_ref: str,
    raw_report_ref: str,
    context: PrioritizationContext,
    prioritizer: RiskPrioritizer | None = None,
) -> NormalizedFinding:
    """Normalize one validated SARIF result without discarding unmapped rules."""
    safe_rule_id = rule_id or "unknown"
    if control is None:
        control_id = "unmapped"
        level: NormalizedLevel = "warn"
        enforcement: Literal["block", "warn", "info"] = "warn"
        category: FindingCategory = "other"
        summary = f"Unmapped scanner rule: {safe_rule_id}"
    else:
        control_id = control.control_id
        level = _normalized_level(result.level)
        enforcement = control.enforcement
        category = _control_category(control)
        summary = control.title
    file_name, line = _normalized_location(result)
    severity = _resolve_severity(result, control)
    reachability = _reachability(result)
    exploit_known = _exploit_known(result)
    fingerprint_value: JsonObject = {
        "control_id": control_id,
        "file": _stable_location(file_name) if file_name is not None else "",
        "line": line or 0,
        "category": category,
    }
    if file_name is None or (line is None and not _is_web_location(file_name)):
        fingerprint_value["rule_id"] = safe_rule_id
        fingerprint_value["evidence_ref"] = evidence_ref
    fingerprint = _digest(fingerprint_value)
    group_key = control_id if control is not None else f"{tool_name}:{safe_rule_id}"
    similar_group_id = _digest({"control_or_rule": group_key, "category": category})
    risk_score = (prioritizer or RiskPrioritizer()).score(
        severity,
        reachability,
        context.exposure,
        exploit_known,
    )
    return NormalizedFinding(
        control_id=control_id,
        rule_id=safe_rule_id,
        level=level,
        enforcement=enforcement,
        severity=severity,
        file=file_name,
        line=line,
        summary=summary,
        tool=tool_name,
        tools=(tool_name,),
        evidence_ref=evidence_ref,
        evidence_refs=(evidence_ref,),
        raw_report_ref=raw_report_ref,
        raw_report_refs=(raw_report_ref,),
        fingerprint=fingerprint,
        similar_group_id=similar_group_id,
        reachability=reachability,
        exposure=context.exposure,
        exploit_known=exploit_known,
        risk_score=risk_score,
    )


def deduplicate_findings(findings: Sequence[NormalizedFinding]) -> tuple[NormalizedFinding, ...]:
    """Merge matching cross-tool findings while retaining every raw evidence reference."""
    merged = [_merge_duplicates(list(group)) for group in group_by_fingerprint(findings)]
    return tuple(sorted(merged, key=lambda finding: (-finding.risk_score, finding.fingerprint)))


def _merge_duplicates(findings: list[NormalizedFinding]) -> NormalizedFinding:
    first = findings[0]
    tools = tuple(sorted({tool for finding in findings for tool in finding.tools}))
    evidence_refs = tuple(
        sorted({reference for finding in findings for reference in finding.evidence_refs})
    )
    raw_report_refs = tuple(
        sorted({reference for finding in findings for reference in finding.raw_report_refs})
    )
    severity = max(findings, key=lambda finding: _severity_rank(finding.severity)).severity
    enforcement = max(
        (finding.enforcement for finding in findings),
        key=lambda value: {"info": 0, "warn": 1, "block": 2}[value],
    )
    reachability: Reachability = (
        "reachable"
        if any(finding.reachability == "reachable" for finding in findings)
        else "unreachable"
        if all(finding.reachability == "unreachable" for finding in findings)
        else "unknown"
    )
    level = max(
        (finding.level for finding in findings),
        key=lambda value: {"none": 0, "note": 1, "warn": 2, "error": 3}[value],
    )
    data = first.model_dump()
    data.update(
        {
            "tool": ",".join(tools),
            "tools": tools,
            "evidence_ref": evidence_refs[0],
            "evidence_refs": evidence_refs,
            "raw_report_ref": raw_report_refs[0],
            "raw_report_refs": raw_report_refs,
            "severity": severity,
            "enforcement": enforcement,
            "reachability": reachability,
            "level": level,
            "exploit_known": any(finding.exploit_known for finding in findings),
            "risk_score": max(finding.risk_score for finding in findings),
        }
    )
    return NormalizedFinding.model_validate(data)


def _normalized_location(result: SarifResult) -> tuple[str | None, int | None]:
    for location in result.locations:
        physical = location.physical_location
        if physical is None:
            continue
        artifact = physical.artifact_location
        region = physical.region
        file_name = None if artifact is None else artifact.uri
        line = None if region is None else region.start_line
        if isinstance(file_name, str) and file_name.strip():
            return _normalize_file_uri(file_name), line
    return None, None


def _normalize_file_uri(value: str) -> str:
    normalized = value.replace("\\", "/").strip()
    if normalized.startswith("file://"):
        normalized = normalized[7:]
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or value


def _is_web_location(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.hostname is not None


def _stable_location(value: str) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return value
    if parsed.scheme not in {"http", "https"} or parsed.hostname is None:
        return value
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _normalized_level(value: str) -> NormalizedLevel:
    levels: Mapping[str, NormalizedLevel] = {
        "error": "error",
        "warning": "warn",
        "note": "note",
        "none": "none",
    }
    return levels[value]


def _control_category(control: Control) -> FindingCategory:
    category = control.params.get("finding_category")
    categories: Mapping[str, FindingCategory] = {
        "secret": "secret",
        "sca": "sca",
        "other": "other",
    }
    return categories.get(category, "other") if isinstance(category, str) else "other"


def _resolve_severity(result: SarifResult, control: Control | None) -> NormalizedSeverity:
    severity_by_level: Mapping[str, NormalizedSeverity] = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "none": "info",
    }
    sarif_severity = severity_by_level[result.level]
    raw_score = result.properties.get("security-severity")
    score: float | None = None
    if isinstance(raw_score, (str, int, float)) and not isinstance(raw_score, bool):
        try:
            score = float(raw_score)
        except ValueError:
            score = None
    if score is not None and 0 <= score <= 10:
        hinted_severity: NormalizedSeverity = (
            "critical"
            if score >= 9
            else "high"
            if score >= 7
            else "medium"
            if score >= 4
            else "low"
            if score > 0
            else "info"
        )
        sarif_severity = hinted_severity
    if control is None:
        return sarif_severity
    control_severity: NormalizedSeverity = control.severity
    return max(
        (sarif_severity, control_severity),
        key=_severity_rank,
    )


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[value]


def _reachability(result: SarifResult) -> Reachability:
    properties = {key.casefold(): value for key, value in result.properties.items()}
    for key in ("reachability", "reachabilitystatus", "dataflowreachability"):
        value = properties.get(key)
        if isinstance(value, str):
            normalized = value.strip().casefold().replace("-", "_")
            if normalized in {"reachable", "true", "yes"}:
                return "reachable"
            if normalized in {"unreachable", "not_reachable", "false", "no"}:
                return "unreachable"
    for key in ("reachable", "isreachable"):
        value = properties.get(key)
        if isinstance(value, bool):
            return "reachable" if value else "unreachable"
        if isinstance(value, str) and value.strip().casefold() in {"true", "false"}:
            return "reachable" if value.strip().casefold() == "true" else "unreachable"
    return "reachable" if result.code_flows else "unknown"


def _exploit_known(result: SarifResult) -> bool:
    properties = {key.casefold(): value for key, value in result.properties.items()}
    for key in ("exploitknown", "knownexploit", "knownexploited", "cisa_kev"):
        value = properties.get(key)
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().casefold() in {"true", "yes", "known"}:
            return True
    return False


def _digest(value: JsonObject) -> str:
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def normalize_sarif(
    sarif: dict[str, object],
    control: Control,
    mode: RunMode,
    authority: Authority,
) -> list[Finding]:
    """Normalize SARIF and drop results missing file, line, or evidence; @req REQ-004."""
    findings: list[Finding] = []
    if sarif.get("version") != "2.1.0":
        raise SarifError("gitleaks must return SARIF version 2.1.0")
    runs = sarif.get("runs")
    if not isinstance(runs, list):
        raise SarifError("SARIF runs must be an array")

    for run in runs:
        if not isinstance(run, dict):
            raise SarifError("SARIF run must be an object")
        tool = _tool_name(run)
        results = run.get("results")
        if not isinstance(results, list):
            raise SarifError("SARIF run results must be an array")
        for result in results:
            if not isinstance(result, dict):
                raise SarifError("SARIF result must be an object")
            location = _first_location(result)
            if location is None:
                continue
            file_name, line = location
            if not file_name or line is None or line < 1:
                continue
            rule_id = result.get("ruleId")
            safe_rule_id = rule_id if isinstance(rule_id, str) else "unknown"
            configured_category = control.params.get("finding_category")
            if configured_category == "secret":
                category: FindingCategory = "secret"
            elif configured_category == "sca":
                category = "sca"
            elif configured_category == "other":
                category = "other"
            else:
                raise SarifError(
                    f"{control.control_id} params.finding_category must be secret, sca, or other"
                )
            evidence_payload: JsonObject = {
                "control_id": control.control_id,
                "category": category,
                "stage": control.sdlc_stage,
                "severity": control.severity,
                "file": file_name,
                "line": line,
                "tool": tool,
            }
            evidence_ref = "sha256:" + hashlib.sha256(rfc8785.dumps(evidence_payload)).hexdigest()
            fingerprint = (
                "sha256:"
                + hashlib.sha256(
                    rfc8785.dumps({"evidence_ref": evidence_ref, "rule_id": safe_rule_id})
                ).hexdigest()
            )
            findings.append(
                Finding(
                    control_id=control.control_id,
                    category=category,
                    stage=control.sdlc_stage,
                    severity=control.severity,
                    file=file_name,
                    line=line,
                    evidence_ref=evidence_ref,
                    tool=tool,
                    fingerprint=fingerprint,
                    mode=mode,
                    authority=authority,
                )
            )
    return findings


def _tool_name(run: dict[str, object]) -> str:
    tool = run.get("tool")
    if isinstance(tool, dict):
        driver = tool.get("driver")
        if isinstance(driver, dict):
            name = driver.get("name")
            if isinstance(name, str) and name:
                return name
    return "gitleaks"


def _first_location(result: dict[str, object]) -> tuple[str, int | None] | None:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return None
    location = locations[0]
    if not isinstance(location, dict):
        return None
    physical = location.get("physicalLocation")
    if not isinstance(physical, dict):
        return None
    artifact = physical.get("artifactLocation")
    region = physical.get("region")
    if not isinstance(artifact, dict) or not isinstance(region, dict):
        return None
    file_name = artifact.get("uri")
    line = region.get("startLine")
    if not isinstance(file_name, str) or not file_name:
        return None
    if not isinstance(line, int) or isinstance(line, bool):
        return None
    return file_name, line
