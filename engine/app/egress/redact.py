"""Secret and PII redaction before any model or agent egress. @req REQ-023"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass

from app.egress.classify import (
    DetectionSpan,
    GitleaksTextDetector,
    PresidioTextDetector,
    TextDetector,
)
from app.json_types import JsonValue

_SECRET_PATTERNS = (
    re.compile(
        r"""(?ix)\b(?:api[_-]?key|secret|token|password|credential)\b\s*[:=]\s*\\?["']?"""
        r"""(?P<value>[A-Za-z0-9_./+=:-]{6,})"""
    ),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?"
        r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
)
_EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Redacted text and client-only placeholder mapping."""

    text: str
    placeholders: Mapping[str, str]
    redaction_count: int


class Redactor:
    """Replace detected secrets and PII with stable, keyed local placeholders."""

    def __init__(
        self,
        placeholder_key: bytes,
        *,
        secret_detector: TextDetector | None = None,
        pii_detector: TextDetector | None = None,
    ) -> None:
        if len(placeholder_key) < 32:
            raise ValueError("placeholder key must contain at least 32 bytes")
        self._placeholder_key = bytes(placeholder_key)
        self._secret_detector = secret_detector or GitleaksTextDetector()
        self._pii_detector = pii_detector or PresidioTextDetector()

    def redact(self, text: str) -> RedactionResult:
        """Redact text in memory; preserve a reversible map only on the client."""
        spans: list[DetectionSpan] = []
        for pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(text):
                group = match.span("value") if "value" in match.groupdict() else match.span()
                spans.append(DetectionSpan(group[0], group[1], "secret"))
        for match in _EMAIL_PATTERN.finditer(text):
            spans.append(DetectionSpan(match.start(), match.end(), "pii:email_address"))
        spans.extend(self._secret_detector.scan(text))
        spans.extend(self._pii_detector.scan(text))

        valid = sorted(
            {
                (span.start, span.end, span.category)
                for span in spans
                if 0 <= span.start < span.end <= len(text)
            },
            key=lambda item: (item[0], -(item[1] - item[0]), item[2]),
        )
        placeholders: dict[str, str] = {}
        output: list[str] = []
        cursor = 0
        count = 0
        for start, end, category in valid:
            if start < cursor:
                continue
            value = text[start:end]
            placeholder = self._placeholder(category, value)
            placeholders.setdefault(placeholder, value)
            output.extend((text[cursor:start], placeholder))
            cursor = end
            count += 1
        output.append(text[cursor:])
        return RedactionResult(
            text="".join(output),
            placeholders=dict(placeholders),
            redaction_count=count,
        )

    def restore(self, text: str, placeholders: Mapping[str, str]) -> str:
        """Restore placeholders only on the client holding the local mapping."""
        restored = text
        for placeholder, original in placeholders.items():
            restored = restored.replace(placeholder, original)
        return restored

    def restore_payload(
        self,
        payload: JsonValue,
        placeholders: Mapping[str, str],
    ) -> JsonValue:
        """Restore a validated JSON response locally without exposing the map."""
        if isinstance(payload, str):
            return self.restore(payload, placeholders)
        if isinstance(payload, list):
            return [self.restore_payload(value, placeholders) for value in payload]
        if isinstance(payload, dict):
            return {
                key: self.restore_payload(value, placeholders) for key, value in payload.items()
            }
        return payload

    def _placeholder(self, category: str, value: str) -> str:
        digest = hmac.new(
            self._placeholder_key,
            f"{category}\0{value}".encode(),
            hashlib.sha256,
        ).hexdigest()[:12]
        safe_category = re.sub(r"[^A-Z0-9]+", "_", category.upper()).strip("_")
        return f"<REDACTED_{safe_category}_{digest}>"
