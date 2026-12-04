"""Client-side Model B redaction proxy and TLS 1.3 mTLS transport. @req REQ-012"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.councils.contracts import AgentPrompt
from app.egress.classify import RepositoryLabel
from app.egress.gate import EgressGate, EgressRequest
from app.egress.redact import Redactor
from app.egress.slicing import TreeSitterSliceExtractor
from app.host.stateless import (
    HostResponseIntegrityError,
    HostRoundRequest,
    HostRoundResponse,
    verify_host_response,
)
from app.json_types import JsonObject, JsonValue


class ForwardProxyError(RuntimeError):
    """Sanitized Model B proxy transport failure."""


class ForwardProxyTransport(Protocol):
    """Transport for the client-side forward proxy."""

    def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
        """POST one egress-approved request using authenticated transport."""


class MutualTLS13Transport:
    """HTTPS transport requiring both client certificates and TLS 1.3 only."""

    def __init__(
        self,
        *,
        ca_bundle: Path,
        client_certificate: Path,
        client_private_key: Path,
        max_response_bytes: int = 2_000_000,
    ) -> None:
        if max_response_bytes < 1:
            raise ValueError("maximum response size must be positive")
        self._max_response_bytes = max_response_bytes
        self._context = ssl.create_default_context(cafile=str(ca_bundle))
        self._context.minimum_version = ssl.TLSVersion.TLSv1_3
        self._context.maximum_version = ssl.TLSVersion.TLSv1_3
        self._context.load_cert_chain(
            certfile=str(client_certificate),
            keyfile=str(client_private_key),
        )

    @property
    def tls_context(self) -> ssl.SSLContext:
        """Return the configured context for deterministic TLS policy checks."""
        return self._context

    def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
        """Send approved bytes over verified TLS 1.3 with the configured client identity."""
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Model B endpoint must be an authenticated HTTPS URL")
        request = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=timeout_seconds,
                context=self._context,
            ) as response:
                body = response.read(self._max_response_bytes + 1)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ForwardProxyError("Model B host request failed") from error
        if not isinstance(body, bytes):
            raise ForwardProxyError("Model B host returned a non-byte response")
        if len(body) > self._max_response_bytes:
            raise ForwardProxyError("Model B host response exceeded the size limit")
        return body


class ModelBClientRoundRequest(BaseModel):
    """Local source input to one independently retryable Model B round."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1, max_length=200)
    session_id: str = Field(min_length=1, max_length=200)
    round_number: int = Field(ge=1)
    prompt: AgentPrompt
    state_slice: JsonObject
    source_path: str = Field(min_length=1, max_length=1000)
    source_text: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    repository_label: RepositoryLabel = "unsure"
    workspace_snippets_opt_in: bool = False
    zero_retention_terms_verified: bool = False


@dataclass(frozen=True, slots=True)
class VerifiedModelBRound:
    """Validated host response and its locally restored output/state."""

    request: HostRoundRequest
    response: HostRoundResponse
    output: JsonValue
    new_blackboard_state: JsonObject


class ModelBForwardProxyClient:
    """Redact, minimize, send, and verify one self-contained remote council round."""

    def __init__(
        self,
        *,
        endpoint: str,
        gate: EgressGate,
        slicer: TreeSitterSliceExtractor,
        transport: ForwardProxyTransport,
        trusted_host_public_key: bytes,
        redactor: Redactor,
        timeout_seconds: float = 30.0,
    ) -> None:
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Model B host endpoint must be an HTTPS URL")
        if timeout_seconds <= 0 or timeout_seconds > 600:
            raise ValueError("Model B timeout must be between zero and 600 seconds")
        self._endpoint = endpoint
        self._gate = gate
        self._slicer = slicer
        self._transport = transport
        self._trusted_host_public_key = trusted_host_public_key
        self._redactor = redactor
        self._timeout_seconds = timeout_seconds

    def execute_round(
        self,
        request: ModelBClientRoundRequest,
        *,
        output_schema: type[BaseModel],
    ) -> VerifiedModelBRound:
        """Validate host integrity and output schema before returning local commit material."""
        source_slice = self._slicer.extract(
            request.source_path,
            request.source_text,
            start_line=request.start_line,
            end_line=request.end_line,
        )
        prompt = request.prompt.model_copy(
            update={
                "data_block": json.dumps(
                    {
                        "source_ref": (
                            f"{source_slice.path}:{source_slice.start_line}-{source_slice.end_line}"
                        ),
                        "source_slice": source_slice.text,
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                ),
                "context_block": '{"kind":"MINIMIZED_UNTRUSTED_DATA"}',
            }
        )
        host_request = HostRoundRequest(
            request_id=request.request_id,
            session_id=request.session_id,
            round_number=request.round_number,
            prompt=prompt,
            state_slice=request.state_slice,
            snippets=(source_slice.text,),
        )
        egress_request = EgressRequest(
            request_id=request.request_id,
            consumer="model_b_host",
            repository_label=request.repository_label,
            paths=(request.source_path,),
            payload=host_request.model_dump(mode="json"),
            snippet=source_slice.text,
            workspace_snippets_opt_in=request.workspace_snippets_opt_in,
            zero_retention_terms_verified=request.zero_retention_terms_verified,
        )
        decision = self._gate.prepare(egress_request)
        if not decision.allowed or decision.payload is None:
            raise ForwardProxyError(f"Model B request blocked: {decision.reason_code}")
        if not isinstance(decision.payload, dict):
            raise ForwardProxyError("approved Model B payload was not an object")
        approved_request = HostRoundRequest.model_validate(decision.payload)
        try:
            body = self._transport.post(
                self._endpoint,
                json.dumps(
                    approved_request.model_dump(mode="json"),
                    ensure_ascii=True,
                    separators=(",", ":"),
                ).encode("utf-8"),
                self._timeout_seconds,
            )
            response_data: object = json.loads(body)
        except (ForwardProxyError, TimeoutError, OSError, ValueError) as error:
            raise ForwardProxyError("Model B host returned no valid response") from error
        try:
            verified = verify_host_response(
                response_data,
                approved_request,
                trusted_public_key=self._trusted_host_public_key,
                output_schema=output_schema,
            )
        except HostResponseIntegrityError as error:
            raise ForwardProxyError("Model B host response failed integrity validation") from error

        parsed_output = output_schema.model_validate(verified.output)
        output_value = self._redactor.restore_payload(
            parsed_output.model_dump(mode="json"),
            decision.placeholders,
        )
        restored_output = output_schema.model_validate(output_value).model_dump(mode="json")
        restored_state = self._redactor.restore_payload(
            verified.new_blackboard_state,
            decision.placeholders,
        )
        if not isinstance(restored_state, dict):
            raise ForwardProxyError("restored Model B state is not a JSON object")
        return VerifiedModelBRound(
            request=approved_request,
            response=verified,
            output=restored_output,
            new_blackboard_state=restored_state,
        )
