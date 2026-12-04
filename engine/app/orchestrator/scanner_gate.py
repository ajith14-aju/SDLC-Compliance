"""Authoritative SARIF ingestion and policy gate. @req REQ-004"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from app.catalog.control_models import Control
from app.catalog.loader import load_catalog
from app.json_types import JsonObject, JsonValue
from app.ledger.hashchain import LedgerSink
from app.policy.base import Decision, Policy
from app.runtime.clock import Clock
from app.runtime.store import Store
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.ingest import IngestionError, ScannerReport, ingest_sarif_reports
from app.scanners.normalize import (
    Authority,
    Finding,
    NormalizedFinding,
    PrioritizationContext,
    RunMode,
)

GateDecision = Literal["pass", "block", "warn"]


@dataclass(frozen=True, slots=True)
class ScannerGateResult:
    """Sanitized outcome of one scanner batch and deterministic policy evaluation."""

    run_id: str
    mode: RunMode
    authority: Authority
    authority_label: str
    decision: GateDecision
    findings: tuple[NormalizedFinding, ...]
    finding_decisions: tuple[Decision, ...]
    errors: tuple[IngestionError, ...]
    exit_code: int

    def to_dict(self) -> JsonObject:
        """Return summaries and evidence references without raw scanner messages."""
        findings: list[JsonValue] = []
        for finding, action in zip(self.findings, self.finding_decisions, strict=True):
            findings.append(
                {
                    "control_id": finding.control_id,
                    "tools": list(finding.tools),
                    "severity": finding.severity,
                    "decision": action,
                    "risk_score": finding.risk_score,
                    "file": finding.file,
                    "line": finding.line,
                    "evidence_ref": finding.evidence_ref,
                    "raw_report_refs": list(finding.raw_report_refs),
                }
            )
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "authority": self.authority,
            "authority_label": self.authority_label,
            "decision": self.decision,
            "findings": findings,
            "errors": [error.model_dump(mode="json") for error in self.errors],
            "summary": [_summary_line(finding) for finding in self.findings],
        }


def run_sarif_gate(
    reports: tuple[ScannerReport, ...],
    *,
    catalog_root: Path,
    mapping_path: Path,
    policy: Policy,
    ledger: LedgerSink,
    store: Store,
    clock: Clock,
    mode: RunMode,
    exposure: Literal["development", "staging", "production"] = "development",
) -> ScannerGateResult:
    """Ingest scanner SARIF, evaluate mapped controls, and persist signed CI evidence."""
    catalog = load_catalog(catalog_root)
    controls = {control.control_id: control for control in (*catalog.promoted, *catalog.drafts)}
    mappings = ScannerControlMappings.from_yaml(mapping_path)
    ingested = ingest_sarif_reports(
        reports,
        mappings,
        controls,
        context=PrioritizationContext(exposure=exposure),
    )
    run_id = str(uuid.uuid4())
    authority: Authority = "authoritative" if mode == "ci" else "advisory"
    authority_label = (
        "AUTHORITATIVE - CI GATE" if authority == "authoritative" else "ADVISORY - NOT THE GATE"
    )
    actions: list[Decision] = []
    for finding in ingested.findings:
        control = controls.get(finding.control_id)
        if control is None:
            action: Decision = "warn"
        else:
            policy_finding = _policy_finding(finding, control, mode, authority)
            action = policy.decide(policy_finding, control)
        if mode == "local" and action == "block":
            action = "warn"
        actions.append(action)

    if ingested.errors:
        decision: GateDecision = "block" if mode == "ci" else "warn"
    elif mode == "ci" and "block" in actions:
        decision = "block"
    elif actions:
        decision = "warn"
    else:
        decision = "pass"
    exit_code = 1 if decision == "block" else 0
    result = ScannerGateResult(
        run_id=run_id,
        mode=mode,
        authority=authority,
        authority_label=authority_label,
        decision=decision,
        findings=ingested.findings,
        finding_decisions=tuple(actions),
        errors=ingested.errors,
        exit_code=exit_code,
    )
    for finding, action in zip(ingested.findings, actions, strict=True):
        ledger.append(
            "scanner_finding",
            {
                "run_id": run_id,
                "control_id": finding.control_id,
                "tools": list(finding.tools),
                "decision": action,
                "evidence_ref": finding.evidence_ref,
                "raw_report_refs": list(finding.raw_report_refs),
            },
            clock.now().isoformat(),
            actor="sdlc-engine",
            reasoning="Deterministic policy evaluation of validated scanner evidence.",
        )
    ledger.append(
        "scanner_gate_decision",
        {
            "run_id": run_id,
            "mode": mode,
            "authority": authority,
            "decision": decision,
            "finding_count": len(ingested.findings),
            "ingestion_error_count": len(ingested.errors),
        },
        clock.now().isoformat(),
        actor="sdlc-engine",
        reasoning="Scanner batch gate outcome.",
    )
    store.save(run_id, result.to_dict())
    return result


def _policy_finding(
    finding: NormalizedFinding,
    control: Control,
    mode: RunMode,
    authority: Authority,
) -> Finding:
    category_value = control.params.get("finding_category")
    categories: dict[str, Literal["secret", "sca", "other"]] = {
        "secret": "secret",
        "sca": "sca",
        "other": "other",
    }
    if not isinstance(category_value, str) or category_value not in categories:
        raise ValueError(f"{control.control_id} has an unsupported finding category")
    return Finding(
        control_id=finding.control_id,
        category=categories[category_value],
        stage=control.sdlc_stage,
        severity=finding.severity,
        file=finding.file,
        line=finding.line,
        evidence_ref=finding.evidence_ref,
        tool=",".join(finding.tools),
        fingerprint=finding.fingerprint,
        mode=mode,
        authority=authority,
    )


def _summary_line(finding: NormalizedFinding) -> str:
    if finding.file is not None and finding.line is not None:
        return f"{finding.control_id} {finding.file}:{finding.line}"
    return f"{finding.control_id} evidence:{finding.evidence_ref}"
