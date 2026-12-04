"""Compatibility exports for the shared privacy redaction gateway. @req REQ-023"""

from app.egress.redact import RedactionResult, Redactor

__all__ = ["RedactionResult", "Redactor"]
