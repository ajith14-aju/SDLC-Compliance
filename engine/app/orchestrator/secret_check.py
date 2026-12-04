"""Deterministic gitleaks-to-policy-to-ledger vertical slice. @req REQ-004"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from app.catalog.control_models import Control
from app.json_types import JsonObject
from app.ledger.hashchain import LedgerSink
from app.policy.base import Decision, Policy
from app.runtime.clock import Clock
from app.runtime.store import Store
from app.scanners.base import Scanner
from app.scanners.normalize import Authority, Finding, RunMode, normalize_sarif

GateDecision = Literal["block", "pass"]


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Sanitized report and process exit status."""

    run_id: str
    mode: RunMode
    authority: Authority
    authority_label: str
    decision: GateDecision
    findings: tuple[Finding, ...]
    finding_decisions: tuple[Decision, ...]
    exit_code: int

    def to_dict(self) -> JsonObject:
        """Return JSON-safe, secret-free report fields. @req REQ-017"""
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "authority": self.authority,
            "authority_label": self.authority_label,
            "decision": self.decision,
            "findings": [
                {**finding.to_dict(), "decision": finding_decision}
                for finding, finding_decision in zip(
                    self.findings, self.finding_decisions, strict=True
                )
            ],
            "summary": [_finding_summary(finding) for finding in self.findings],
        }


def _finding_summary(finding: Finding) -> str:
    if finding.file is not None and finding.line is not None:
        return f"{finding.control_id} {finding.file}:{finding.line}"
    return f"{finding.control_id} evidence:{finding.evidence_ref}"


def run_secret_check(
    repository: Path,
    base: str,
    head: str,
    control: Control,
    scanner: Scanner,
    policy: Policy,
    ledger: LedgerSink,
    store: Store,
    clock: Clock,
    mode: RunMode,
) -> CheckResult:
    """Run deterministic scanner, policy and signed evidence recording; @req REQ-004."""
    authority: Authority = "authoritative" if mode == "ci" else "advisory"
    authority_label = (
        "AUTHORITATIVE - CI GATE" if authority == "authoritative" else "ADVISORY - NOT THE GATE"
    )
    run_id = str(uuid.uuid4())
    started_at = clock.now().isoformat()
    sarif = scanner.scan(repository, base, head)
    findings = normalize_sarif(sarif, control, mode, authority)
    decisions = [policy.decide(finding, control) for finding in findings]
    outcome: GateDecision = "block" if "block" in decisions else "pass"

    for finding, decision in zip(findings, decisions, strict=True):
        store.save_evidence(finding.evidence_ref, finding.evidence_payload())
        ledger.append(
            "finding",
            {"run_id": run_id, "finding": finding.to_dict(), "policy_decision": decision},
            clock.now().isoformat(),
        )
    ledger.append(
        "decision",
        {
            "run_id": run_id,
            "mode": mode,
            "authority": authority,
            "authority_label": authority_label,
            "decision": outcome,
            "finding_count": len(findings),
        },
        clock.now().isoformat(),
    )
    result = CheckResult(
        run_id=run_id,
        mode=mode,
        authority=authority,
        authority_label=authority_label,
        decision=outcome,
        findings=tuple(findings),
        finding_decisions=tuple(decisions),
        exit_code=1 if outcome == "block" else 0,
    )
    store.save(
        run_id,
        {
            **result.to_dict(),
            "base": base,
            "head": head,
            "started_at": started_at,
        },
    )
    return result
