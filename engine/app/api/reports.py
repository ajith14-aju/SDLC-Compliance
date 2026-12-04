"""Go/No-Go and council report serialization. @req REQ-007"""

from app.evidence.assertion_support import (
    AssertionSupportReport,
    verify_assertion_support_report,
)
from app.release.readiness import ReleaseReadinessReport


def serialize_release_readiness_report(report: ReleaseReadinessReport) -> dict[str, object]:
    """Render a validated release report without changing its authority label."""
    return report.model_dump(mode="json")


def serialize_assertion_support_report(
    report: AssertionSupportReport,
    trusted_public_key: bytes,
) -> dict[str, object]:
    """Render a signature-verified management assertion evidence map."""
    if not verify_assertion_support_report(report, trusted_public_key):
        raise ValueError("assertion support report signature or hash verification failed")
    return report.model_dump(mode="json")
