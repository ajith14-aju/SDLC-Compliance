"""Client-owned retry progress and idempotent Model B round commits. @req REQ-012"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime
from threading import RLock
from typing import Protocol

import rfc8785
from pydantic import BaseModel

from app.egress.proxy import (
    ModelBClientRoundRequest,
    ModelBForwardProxyClient,
    VerifiedModelBRound,
)
from app.host.stateless import HostRoundRequest
from app.json_types import JsonObject, validate_json_value
from app.ledger.hashchain import HashChainLedger


class RoundReplayConflict(ValueError):
    """Raised when a retry reuses a request ID for different round content."""


class RoundProgressStore(Protocol):
    """Client-side durable progress contract; the host never stores round status."""

    def load_completed(
        self,
        request_id: str,
        request_sha256: str,
    ) -> tuple[VerifiedModelBRound, str] | None:
        """Return the committed result only when its input digest matches."""

    def mark_pending(self, request_id: str, request_sha256: str) -> None:
        """Persist a retryable round marker before network I/O."""

    def mark_completed(
        self,
        request_id: str,
        request_sha256: str,
        result: VerifiedModelBRound,
        ledger_ref: str,
    ) -> None:
        """Persist the validated result after the local commit succeeds."""


class RoundStateWriter(Protocol):
    """Idempotent local-blackboard adapter keyed by the council request ID."""

    def apply(self, request: HostRoundRequest, result: VerifiedModelBRound) -> None:
        """Commit validated output and state locally; repeated IDs must be harmless."""


class RoundCommitter(Protocol):
    """Local blackboard and hash-chain commit contract for one verified round."""

    def commit_once(
        self,
        request: HostRoundRequest,
        result: VerifiedModelBRound,
        request_sha256: str,
    ) -> str:
        """Atomically or idempotently commit validated state and return its ledger hash."""


class InMemoryRoundProgressStore:
    """NOT FOR PRODUCTION: process-local round progress implementation for tests."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self) -> None:
        self._lock = RLock()
        self._pending: dict[str, str] = {}
        self._completed: dict[str, tuple[str, VerifiedModelBRound, str]] = {}

    def load_completed(
        self,
        request_id: str,
        request_sha256: str,
    ) -> tuple[VerifiedModelBRound, str] | None:
        with self._lock:
            completed = self._completed.get(request_id)
            if completed is None:
                self._assert_matching_digest(request_id, request_sha256)
                return None
            prior_digest, result, ledger_ref = completed
            if prior_digest != request_sha256:
                raise RoundReplayConflict("request ID was reused for different round content")
            return result, ledger_ref

    def mark_pending(self, request_id: str, request_sha256: str) -> None:
        with self._lock:
            self._assert_matching_digest(request_id, request_sha256)
            if request_id not in self._completed:
                self._pending[request_id] = request_sha256

    def mark_completed(
        self,
        request_id: str,
        request_sha256: str,
        result: VerifiedModelBRound,
        ledger_ref: str,
    ) -> None:
        with self._lock:
            self._assert_matching_digest(request_id, request_sha256)
            prior = self._completed.get(request_id)
            if prior is not None and prior[2] != ledger_ref:
                raise RoundReplayConflict("request ID already has a different ledger commit")
            self._completed[request_id] = (request_sha256, result, ledger_ref)
            self._pending.pop(request_id, None)

    def _assert_matching_digest(self, request_id: str, request_sha256: str) -> None:
        prior_digest = self._pending.get(request_id)
        if prior_digest is not None and prior_digest != request_sha256:
            raise RoundReplayConflict("request ID was reused for different round content")


class LedgerRoundCommitter:
    """Append one content-addressed round event after an idempotent local state write."""

    def __init__(
        self,
        ledger: HashChainLedger,
        state_writer: RoundStateWriter,
        *,
        timestamp: Callable[[], str] | None = None,
    ) -> None:
        self._ledger = ledger
        self._state_writer = state_writer
        self._timestamp = timestamp or (lambda: datetime.now(UTC).isoformat())
        self._lock = RLock()

    def commit_once(
        self,
        request: HostRoundRequest,
        result: VerifiedModelBRound,
        request_sha256: str,
    ) -> str:
        """Commit only verified response metadata and locate prior commits on retries."""
        with self._lock:
            prior = self._find_prior(request.request_id)
            if prior is not None:
                if prior[1] != request_sha256:
                    raise RoundReplayConflict(
                        "request ID was already committed for different round content"
                    )
                self._state_writer.apply(request, result)
                return prior[0]
            self._state_writer.apply(request, result)
            state_sha256 = hashlib.sha256(
                rfc8785.dumps(validate_json_value(result.new_blackboard_state))
            ).hexdigest()
            output_sha256 = hashlib.sha256(rfc8785.dumps(result.output)).hexdigest()
            data: JsonObject = {
                "request_id": request.request_id,
                "session_id": request.session_id,
                "round_number": request.round_number,
                "request_sha256": request_sha256,
                "host_response_sha256": result.response.response_sha256,
                "output_sha256": output_sha256,
                "state_sha256": state_sha256,
            }
            return self._ledger.append(
                "model_b_round_committed",
                data,
                self._timestamp(),
                actor="system:model-b-client",
                reasoning="Commit client-validated, integrity-verified council round.",
            )

    def _find_prior(self, request_id: str) -> tuple[str, str] | None:
        for entry in self._ledger.read_verified_entries():
            record = json.loads(entry.canonical_record)
            if not isinstance(record, dict):
                continue
            payload = record.get("payload")
            if (
                not isinstance(payload, dict)
                or payload.get("event_type") != "model_b_round_committed"
            ):
                continue
            data = payload.get("data")
            if isinstance(data, dict) and data.get("request_id") == request_id:
                entry_hash = record.get("hash")
                request_digest = data.get("request_sha256")
                if isinstance(entry_hash, str) and isinstance(request_digest, str):
                    return entry_hash, request_digest
        return None


class ModelBRoundExecutor:
    """Track retry state locally and commit only a schema- and signature-verified response."""

    def __init__(
        self,
        proxy: ModelBForwardProxyClient,
        progress: RoundProgressStore,
        committer: RoundCommitter,
    ) -> None:
        self._proxy = proxy
        self._progress = progress
        self._committer = committer

    def execute(
        self,
        request: ModelBClientRoundRequest,
        *,
        output_schema: type[BaseModel],
    ) -> VerifiedModelBRound:
        """Retry the same request ID without producing duplicate ledger entries."""
        request_sha256 = hashlib.sha256(
            rfc8785.dumps(validate_json_value(request.model_dump(mode="json")))
        ).hexdigest()
        completed = self._progress.load_completed(request.request_id, request_sha256)
        if completed is not None:
            return completed[0]
        self._progress.mark_pending(request.request_id, request_sha256)
        result = self._proxy.execute_round(request, output_schema=output_schema)
        ledger_ref = self._committer.commit_once(
            result.request,
            result,
            request_sha256,
        )
        self._progress.mark_completed(
            request.request_id,
            request_sha256,
            result,
            ledger_ref,
        )
        return result
