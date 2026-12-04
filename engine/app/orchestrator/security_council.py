"""Scanner-first adapter for the specialist security council. @req REQ-020"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Literal

from app.catalog.control_models import Control
from app.councils.contracts import (
    CouncilTask,
    SecurityEvidence,
    SecurityFinding,
    UntrustedDataBlock,
    ValidatedToolEvidence,
)
from app.councils.contracts import (
    EvidenceCitation as CouncilEvidenceCitation,
)
from app.councils.security import SecurityCouncil, finding_id
from app.orchestrator.contracts import (
    CouncilFinding,
    CouncilReport,
    CouncilRunContext,
    EdgeCase,
    EvidenceCitation,
    HumanOpenItem,
)
from app.orchestrator.scanner_gate import ScannerGateResult
from app.scanners.normalize import NormalizedFinding

ScannerPreflight = Callable[[CouncilRunContext], ScannerGateResult]


class ScannerSecurityCouncil:
    """Run Step 10 scanner/policy checks before invoking any council model."""

    def __init__(
        self,
        security_council: SecurityCouncil,
        scanner_preflight: ScannerPreflight,
    ) -> None:
        self._security_council = security_council
        self._controls: Mapping[str, Control] = security_council.controls
        self._scanner_preflight = scanner_preflight

    def run(self, request: CouncilRunContext) -> CouncilReport:
        """Return validated findings, with unsupported scanner evidence routed to a human."""
        gate = self._scanner_preflight(request)
        open_items: list[HumanOpenItem] = []
        if gate.errors:
            return CouncilReport(
                open_items=(
                    HumanOpenItem(
                        item_id=f"security-scan-errors-{request.event.request_id}",
                        summary="Deterministic scanner evidence could not be fully validated",
                        reason="; ".join(error.message for error in gate.errors)[:2000],
                    ),
                ),
            )

        evidence: list[SecurityEvidence] = []
        for finding in gate.findings:
            item = self._security_evidence(finding)
            if item is None:
                open_items.append(
                    HumanOpenItem(
                        item_id=f"security-evidence-{finding.fingerprint[:32]}",
                        summary="Scanner finding needs a supported control and traceable location",
                        reason=(
                            f"Scanner evidence {finding.evidence_ref} could not be mapped to "
                            "a catalog control and file/line or requirement ID."
                        ),
                        citations=(
                            EvidenceCitation(
                                kind="evidence",
                                reference=finding.evidence_ref,
                            ),
                        ),
                    )
                )
                continue
            evidence.append(item)

        if not evidence:
            return CouncilReport(open_items=tuple(open_items))

        task = self._council_task(request, gate, evidence)
        review = self._security_council.review(task, evidence)
        output_findings = tuple(_orchestration_finding(item) for item in review.findings)
        returned_refs = {finding.evidence_ref for finding in review.findings}
        for item in evidence:
            if item.evidence_ref not in returned_refs:
                open_items.append(
                    HumanOpenItem(
                        item_id=f"security-review-missing-{item.evidence_ref[-32:]}",
                        summary="Security council did not return a complete finding",
                        reason=(
                            "Deterministic scanner evidence remains available to the gate, "
                            "but the council did not provide the required explanation, "
                            "suggested fix, and confidence."
                        ),
                        citations=(
                            EvidenceCitation(
                                kind="evidence",
                                reference=item.evidence_ref,
                            ),
                        ),
                    )
                )
        open_items.extend(
            HumanOpenItem(
                item_id=f"security-strategy-{request.event.request_id}-{index}",
                summary=item.summary,
                reason=item.reason,
            )
            for index, item in enumerate(review.outcome.human_open_items)
        )
        edge_case = (
            None
            if review.unplanned_edge_case is None
            else _orchestration_edge_case(
                review.unplanned_edge_case.statement,
                review.unplanned_edge_case.citations,
            )
        )
        return CouncilReport(
            findings=output_findings,
            open_items=tuple(open_items),
            token_usage=review.outcome.token_usage,
            edge_case=edge_case,
        )

    def _security_evidence(self, finding: NormalizedFinding) -> SecurityEvidence | None:
        """Keep only scanner findings with a real catalog control and traceable location."""
        if finding.control_id not in self._controls:
            return None
        requirement = None
        if finding.file is not None:
            match = re.search(r"\bREQ-[0-9]{3}\b", finding.file)
            requirement = None if match is None else match.group()
        if requirement is not None:
            return SecurityEvidence(
                control_id=finding.control_id,
                severity=finding.severity,
                requirement_id=requirement,
                evidence_ref=finding.evidence_ref,
                summary=finding.summary,
                tools=finding.tools,
            )
        if finding.file is None or finding.line is None:
            return None
        return SecurityEvidence(
            control_id=finding.control_id,
            severity=finding.severity,
            file=finding.file,
            line=finding.line,
            evidence_ref=finding.evidence_ref,
            summary=finding.summary,
            tools=finding.tools,
        )

    def _council_task(
        self,
        request: CouncilRunContext,
        gate: ScannerGateResult,
        evidence: list[SecurityEvidence],
    ) -> CouncilTask:
        """Create a bounded task whose scanner evidence remains quoted data."""
        context = {
            "request_id": request.event.request_id,
            "event_type": request.event.event_type,
            "repository": request.event.repository,
            "branch": request.event.branch,
            "scanner_run_id": gate.run_id,
            "authority": gate.authority,
            "authority_label": gate.authority_label,
            "gate_decision": gate.decision,
        }
        return CouncilTask(
            task_id=f"{request.event.request_id}:security:{request.round_number}",
            objective=(
                "Review the deterministic scanner findings and provide evidence-backed "
                "security explanations and suggested fixes."
            ),
            scope=f"Security review for {request.event.repository}@{request.event.branch}.",
            data_blocks=(
                UntrustedDataBlock(
                    source_ref=f"orchestration:{request.event.request_id}",
                    content=json.dumps(context, ensure_ascii=True, separators=(",", ":")),
                ),
            ),
            token_budget=max(1, request.remaining_tokens),
            max_rounds=3,
            tool_evidence=tuple(
                ValidatedToolEvidence(
                    fact_key=f"scanner-finding:{index}",
                    value=f"{item.control_id}:{item.severity}",
                    tool_name=",".join(item.tools),
                    result_ref=item.evidence_ref,
                )
                for index, item in enumerate(evidence)
            ),
        )


def _orchestration_finding(
    finding: SecurityFinding,
) -> CouncilFinding:
    """Map a schema-validated security result into the high-level report contract."""
    citations = [
        EvidenceCitation(kind="evidence", reference=finding.evidence_ref),
    ]
    if finding.file is not None and finding.line is not None:
        citations.append(
            EvidenceCitation(
                kind="file_line",
                reference=f"{finding.file}:{finding.line}",
                file=finding.file,
                line=finding.line,
            )
        )
    elif finding.requirement_id is not None:
        citations.append(
            EvidenceCitation(
                kind="requirement",
                reference=finding.requirement_id,
            )
        )
    return CouncilFinding(
        finding_id=finding_id(finding),
        control_id=finding.control_id,
        severity=finding.severity,
        file=finding.file,
        line=finding.line,
        requirement_id=finding.requirement_id,
        evidence_ref=finding.evidence_ref,
        explanation=finding.explanation,
        suggested_fix=finding.suggested_fix,
        confidence=finding.confidence,
        citations=tuple(citations),
    )


def _orchestration_edge_case(
    reason: str,
    citations: tuple[CouncilEvidenceCitation, ...],
) -> EdgeCase:
    """Convert local council citations for the high-level deep-reasoning route."""
    converted: list[EvidenceCitation] = []
    for citation in citations:
        if citation.kind == "file":
            file_name, separator, line_text = citation.reference.rpartition(":")
            if not separator or not line_text.isdigit():
                raise ValueError("file edge-case citations must use file:line references")
            converted.append(
                EvidenceCitation(
                    kind="file_line",
                    reference=citation.reference,
                    file=file_name,
                    line=int(line_text),
                )
            )
        else:
            kind: Literal["requirement", "design", "tool_output", "evidence"]
            if citation.kind == "requirement":
                kind = "requirement"
            elif citation.kind == "design":
                kind = "design"
            elif citation.kind == "tool":
                kind = "tool_output"
            else:
                kind = "evidence"
            converted.append(EvidenceCitation(kind=kind, reference=citation.reference))
    return EdgeCase(reason=reason, citations=tuple(converted))
