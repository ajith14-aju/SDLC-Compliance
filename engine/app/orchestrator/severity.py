"""Rule-based severity classification. @req REQ-010"""

from app.orchestrator.contracts import CouncilFinding, Severity

_SEVERITY_ORDER: tuple[Severity, ...] = ("info", "low", "medium", "high", "critical")


class SeverityClassifier:
    """Choose the highest declared severity; never ask an LLM to classify it."""

    def classify(
        self,
        findings: tuple[CouncilFinding, ...],
        severity_hint: Severity | None = None,
    ) -> Severity:
        """Return the maximum severity among findings and the trusted event hint."""
        candidates = [finding.severity for finding in findings]
        if severity_hint is not None:
            candidates.append(severity_hint)
        if not candidates:
            return "low"
        return max(candidates, key=_SEVERITY_ORDER.index)
