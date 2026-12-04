"""Mandatory policy, minimization, redaction, and audit gate for outbound payloads. @req REQ-023"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Literal, Protocol

import rfc8785
from pydantic import BaseModel, ConfigDict, Field

from app.egress.classify import (
    ClassificationDecision,
    DataClassification,
    DataClassifier,
    RepositoryLabel,
)
from app.egress.minimal_payload import MinimalFinding, build_minimal_payload
from app.egress.redact import Redactor
from app.json_types import JsonValue, validate_json_object, validate_json_value
from app.ledger.hashchain import LedgerSink

EgressConsumer = Literal[
    "ui",
    "engine_local",
    "third_party_agent",
    "model_b_host",
    "vscode_lm",
    "language_model_tool",
    "mcp_client",
    "pr_comment",
]
_AGENT_CONSUMERS = frozenset(
    {
        "engine_local",
        "third_party_agent",
        "model_b_host",
        "vscode_lm",
        "language_model_tool",
        "mcp_client",
        "pr_comment",
    }
)
_THIRD_PARTY_CONSUMERS = frozenset(
    {
        "third_party_agent",
        "model_b_host",
        "vscode_lm",
        "language_model_tool",
        "mcp_client",
        "pr_comment",
    }
)


class EgressRequest(BaseModel):
    """One attempted output to a model, tool, agent, or repository integration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str | None = Field(default=None, min_length=1, max_length=200)
    consumer: EgressConsumer
    repository_label: RepositoryLabel = "unsure"
    paths: tuple[str, ...] = ()
    payload: JsonValue
    findings: tuple[MinimalFinding, ...] = ()
    snippet: str | None = Field(default=None, max_length=100_000)
    workspace_snippets_opt_in: bool = False
    zero_retention_terms_verified: bool = False


class EgressPolicy(BaseModel):
    """Versioned kill switch, retention, snippet, and size policy."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    third_party_zero_retention_terms_configured: bool = False
    allow_snippets_nonsensitive: bool = False
    max_input_bytes: int = Field(default=2_000_000, ge=1, le=20_000_000)
    max_payload_bytes: int = Field(default=32_000, ge=1, le=2_000_000)
    max_local_payload_bytes: int = Field(default=2_000_000, ge=1, le=20_000_000)
    max_snippet_bytes: int = Field(default=2_048, ge=1, le=16_384)


class EgressAuditEntry(BaseModel):
    """Content-free audit record for one allowed or blocked egress attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    consumer: EgressConsumer
    classification: DataClassification
    action: Literal["allow", "block"]
    input_bytes: int = Field(ge=0)
    output_bytes: int = Field(ge=0)
    redaction_count: int = Field(ge=0)
    reason_code: str
    classifier_reasons: tuple[str, ...] = ()


class EgressAuditSink(Protocol):
    """Append-only sink that stores metadata but never prompt or source contents."""

    def record(self, entry: EgressAuditEntry) -> None:
        """Persist one audit entry or raise; callers must not continue on failure."""


class EgressAuditFailure(RuntimeError):
    """Raised when an egress audit record cannot be durably appended."""


class EgressDecision(BaseModel):
    """Payload approved for delivery or a structured denial reason."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    allowed: bool
    consumer: EgressConsumer
    classification: DataClassification
    payload: JsonValue | None = None
    output_bytes: int = Field(ge=0)
    redaction_count: int = Field(ge=0)
    reason_code: str
    placeholders: dict[str, str] = Field(default_factory=dict, exclude=True)


class InMemoryEgressAuditSink:
    """Deterministic test sink; production deployments use the signed audit ledger."""

    def __init__(self) -> None:
        self.entries: list[EgressAuditEntry] = []

    def record(self, entry: EgressAuditEntry) -> None:
        self.entries.append(entry)


class LedgerEgressAuditSink:
    """Append content-free egress metadata to the append-only signed audit ledger."""

    def __init__(
        self,
        ledger: LedgerSink,
        timestamp: Callable[[], str] | None = None,
    ) -> None:
        self._ledger = ledger
        self._timestamp = timestamp or (lambda: datetime.now(UTC).isoformat())

    def record(self, entry: EgressAuditEntry) -> None:
        """Append exactly one metadata-only event; never include the payload."""
        try:
            self._ledger.append(
                "egress_attempt",
                validate_json_object(entry.model_dump(mode="json")),
                self._timestamp(),
                actor="system:egress-gate",
                reasoning="Record outbound payload policy decision without content.",
            )
        except (OSError, RuntimeError, ValueError) as error:
            raise EgressAuditFailure("could not append egress audit metadata") from error


class EgressGate:
    """Enforce classification, routing, minimization, redaction, and event logging."""

    def __init__(
        self,
        classifier: DataClassifier,
        redactor: Redactor,
        audit_sink: EgressAuditSink,
        policy: EgressPolicy | None = None,
    ) -> None:
        self._classifier = classifier
        self._redactor = redactor
        self._audit_sink = audit_sink
        self._policy = policy or EgressPolicy()

    def prepare(self, request: EgressRequest) -> EgressDecision:
        """Return a redacted allowlisted payload and always record its policy outcome."""
        request_id = request.request_id or str(uuid.uuid4())
        classification_payload = validate_json_value(
            {
                "payload": request.payload,
                "findings": [finding.model_dump(mode="json") for finding in request.findings],
            }
        )
        raw_bytes = rfc8785.dumps(classification_payload)
        input_bytes = len(raw_bytes) + len((request.snippet or "").encode("utf-8"))
        classification: DataClassification = "unsure"
        reasons: tuple[str, ...] = ("classification_not_run",)
        action: Literal["allow", "block"] = "block"
        reason_code = "policy_error"
        output_payload: JsonValue | None = None
        output_bytes = 0
        redaction_count = 0
        placeholders: dict[str, str] = {}

        if not self._policy.enabled and request.consumer in _AGENT_CONSUMERS:
            reason_code = "egress_kill_switch_off"
        elif input_bytes > self._policy.max_input_bytes:
            reason_code = "input_size_limit"
        else:
            serialized = raw_bytes.decode("utf-8")
            classification_result: ClassificationDecision = self._classifier.classify(
                serialized + (request.snippet or ""),
                repository_label=request.repository_label,
                paths=request.paths,
            )
            classification = classification_result.classification
            reasons = classification_result.reasons
            output_payload, redaction_count, reason_code, placeholders = self._project_and_redact(
                request,
                classification,
                rfc8785.dumps(request.payload).decode("utf-8"),
            )
            if output_payload is not None:
                output_bytes = len(rfc8785.dumps(output_payload))
                max_bytes = (
                    self._policy.max_local_payload_bytes
                    if request.consumer in ("ui", "engine_local")
                    else self._policy.max_payload_bytes
                )
                if output_bytes > max_bytes:
                    output_payload = None
                    output_bytes = 0
                    reason_code = "output_size_limit"
                else:
                    action = "allow"
                    reason_code = "allowed"

        entry = EgressAuditEntry(
            request_id=request_id,
            consumer=request.consumer,
            classification=classification,
            action=action,
            input_bytes=input_bytes,
            output_bytes=output_bytes,
            redaction_count=redaction_count,
            reason_code=reason_code,
            classifier_reasons=reasons,
        )
        self._audit_sink.record(entry)
        return EgressDecision(
            request_id=request_id,
            allowed=action == "allow",
            consumer=request.consumer,
            classification=classification,
            payload=output_payload,
            output_bytes=output_bytes,
            redaction_count=redaction_count,
            reason_code=reason_code,
            placeholders=placeholders,
        )

    def _project_and_redact(
        self,
        request: EgressRequest,
        classification: DataClassification,
        serialized_payload: str,
    ) -> tuple[JsonValue | None, int, str, dict[str, str]]:
        if request.consumer in _THIRD_PARTY_CONSUMERS:
            if classification in ("sensitive", "unsure"):
                return None, 0, "sensitive_or_uncertain", {}
            if (
                not self._policy.third_party_zero_retention_terms_configured
                or not request.zero_retention_terms_verified
            ):
                return None, 0, "zero_retention_terms_not_configured", {}
            if request.consumer == "model_b_host":
                if (
                    not self._policy.allow_snippets_nonsensitive
                    or not request.workspace_snippets_opt_in
                    or request.snippet is None
                ):
                    return None, 0, "workspace_snippet_opt_in_required", {}
                raw_payload = json.loads(serialized_payload)
                if not isinstance(raw_payload, dict):
                    return None, 0, "model_b_request_invalid", {}
                approved_fields = ["request_id", "session_id", "round_number"]
                if (
                    self._policy.allow_snippets_nonsensitive
                    and request.workspace_snippets_opt_in
                    and classification in ("public", "internal")
                ):
                    approved_fields.extend(("state_slice", "prompt"))
                projected = validate_json_value(
                    {key: raw_payload[key] for key in approved_fields if key in raw_payload}
                )
            else:
                projected = build_minimal_payload(request.findings)
            if request.snippet is not None:
                if (
                    self._policy.allow_snippets_nonsensitive
                    and request.workspace_snippets_opt_in
                    and classification in ("public", "internal")
                ):
                    if len(request.snippet.encode("utf-8")) > self._policy.max_snippet_bytes:
                        return None, 0, "snippet_size_limit", {}
                    projected = validate_json_value(
                        {
                            **(projected if isinstance(projected, dict) else {}),
                            "snippets": [request.snippet],
                        }
                    )
            return self._redact_payload(projected, block_if_redacted=True)

        return self._redact_payload(validate_json_value(json.loads(serialized_payload)))

    def _redact_payload(
        self,
        payload: JsonValue,
        *,
        block_if_redacted: bool = False,
    ) -> tuple[JsonValue | None, int, str, dict[str, str]]:
        serialized = rfc8785.dumps(payload).decode("utf-8")
        try:
            redacted = self._redactor.redact(serialized)
        except (OSError, RuntimeError, ValueError):
            return None, 0, "redaction_unavailable", {}
        try:
            result = json.loads(redacted.text)
        except json.JSONDecodeError:
            return None, redacted.redaction_count, "redaction_invalidated_payload", {}
        if block_if_redacted and redacted.redaction_count:
            return None, redacted.redaction_count, "sensitive_value_found_during_redaction", {}
        return (
            validate_json_value(result),
            redacted.redaction_count,
            "redacted",
            dict(redacted.placeholders),
        )
