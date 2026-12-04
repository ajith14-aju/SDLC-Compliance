"""Memory-only Model B host contract with signed, self-contained round responses. @req REQ-012"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Mapping
from typing import Protocol

import rfc8785
from pydantic import BaseModel, ConfigDict, Field

from app.councils.contracts import AgentPrompt
from app.json_types import JsonObject, JsonValue, validate_json_object, validate_json_value
from app.ledger.signing import LocalDevSigner, Signer


class HostRoundRequest(BaseModel):
    """One independently retryable council round; the host has no session state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1, max_length=200)
    session_id: str = Field(min_length=1, max_length=200)
    round_number: int = Field(ge=1)
    prompt: AgentPrompt
    state_slice: JsonObject
    snippets: tuple[str, ...] = Field(default=(), max_length=8)


class HostLogEntry(BaseModel):
    """Structured log returned to the client; the host does not write request logs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event: str = Field(min_length=1, max_length=100)
    level: str = Field(min_length=1, max_length=20)
    message: str = Field(min_length=1, max_length=1000)


class HostRunResult(BaseModel):
    """Host model output, new candidate blackboard state, and response logs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: JsonValue
    new_blackboard_state: JsonObject
    logs: tuple[HostLogEntry, ...] = ()


class HostRoundResponse(BaseModel):
    """Signed response that the client verifies before local state or ledger writes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1, max_length=200)
    session_id: str = Field(min_length=1, max_length=200)
    round_number: int = Field(ge=1)
    output: JsonValue
    new_blackboard_state: JsonObject
    logs: tuple[HostLogEntry, ...] = ()
    response_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    signer_key_id: str = Field(min_length=1, max_length=300)
    signature_base64: str = Field(min_length=1)

    def unsigned_payload(self) -> JsonObject:
        """Return the exact canonical body covered by response integrity."""
        return validate_json_object(
            {
                "request_id": self.request_id,
                "session_id": self.session_id,
                "round_number": self.round_number,
                "output": self.output,
                "new_blackboard_state": self.new_blackboard_state,
                "logs": [entry.model_dump(mode="json") for entry in self.logs],
                "signer_key_id": self.signer_key_id,
            }
        )


class HostRunner(Protocol):
    """Request-scoped work adapter that holds no session or persistence state."""

    def run(self, request: HostRoundRequest) -> HostRunResult:
        """Run one round and return validated output and candidate state."""


class HostResponseIntegrityError(ValueError):
    """Raised when a Model B host response is malformed, tampered, or misrouted."""


class StatelessModelBHost:
    """Execute one request without file, database, cache, or request-log writes."""

    def __init__(self, runner: HostRunner, signer: Signer) -> None:
        self._runner = runner
        self._signer = signer

    def handle(self, request: HostRoundRequest | Mapping[str, object]) -> HostRoundResponse:
        """Run one self-contained request and erase mutable request references afterward."""
        validated_request = HostRoundRequest.model_validate(request)
        working_context: dict[str, object] = {
            "request": validated_request,
            "prompt": validated_request.prompt,
            "state_slice": validated_request.state_slice,
            "snippets": validated_request.snippets,
        }
        try:
            result = HostRunResult.model_validate(self._runner.run(validated_request))
            unsigned = validate_json_value(
                {
                    "request_id": validated_request.request_id,
                    "session_id": validated_request.session_id,
                    "round_number": validated_request.round_number,
                    "output": result.output,
                    "new_blackboard_state": result.new_blackboard_state,
                    "logs": [entry.model_dump(mode="json") for entry in result.logs],
                    "signer_key_id": self._signer.key_id,
                }
            )
            response_hash = hashlib.sha256(rfc8785.dumps(unsigned)).hexdigest()
            signature = base64.b64encode(self._signer.sign(bytes.fromhex(response_hash))).decode(
                "ascii"
            )
            return HostRoundResponse(
                request_id=validated_request.request_id,
                session_id=validated_request.session_id,
                round_number=validated_request.round_number,
                output=result.output,
                new_blackboard_state=result.new_blackboard_state,
                logs=result.logs,
                response_sha256=response_hash,
                signer_key_id=self._signer.key_id,
                signature_base64=signature,
            )
        finally:
            working_context.clear()


def verify_host_response(
    response: object,
    request: HostRoundRequest,
    *,
    trusted_public_key: bytes,
    output_schema: type[BaseModel],
) -> HostRoundResponse:
    """Validate schema, request binding, canonical hash, and host signature."""
    try:
        validated = HostRoundResponse.model_validate(response)
        if (
            validated.request_id != request.request_id
            or validated.session_id != request.session_id
            or validated.round_number != request.round_number
        ):
            raise HostResponseIntegrityError("host response does not match the round request")
        output_schema.model_validate(validated.output)
        expected_hash = hashlib.sha256(rfc8785.dumps(validated.unsigned_payload())).hexdigest()
        if expected_hash != validated.response_sha256:
            raise HostResponseIntegrityError("host response content hash does not match")
        signature = base64.b64decode(validated.signature_base64, validate=True)
    except (TypeError, ValueError, binascii.Error) as error:
        if isinstance(error, HostResponseIntegrityError):
            raise
        raise HostResponseIntegrityError(
            "host response failed schema or integrity validation"
        ) from error
    if not LocalDevSigner.verify(bytes.fromhex(expected_hash), signature, trusted_public_key):
        raise HostResponseIntegrityError("host response signature is invalid")
    return validated
