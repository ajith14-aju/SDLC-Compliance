"""Dependency-inversion contracts for orchestration workers. @req REQ-018"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from app.orchestrator.contracts import (
    CouncilReport,
    CouncilRunContext,
    EscalationRecord,
    Event,
    OrchestrationResult,
)


class Council(Protocol):
    """Specialist council interface; implementations own no persistent state."""

    def run(self, request: CouncilRunContext) -> CouncilReport:
        """Evaluate one routing stage and return a proposed report."""


class DeepReasoningModel(Protocol):
    """Single-call interface for exceptional cases outside deterministic rules."""

    def advise(
        self,
        request_id: str,
        event: Event,
        council_id: str,
        reason: str,
    ) -> str:
        """Return guidance; use request_id as the provider idempotency key."""


class Store(Protocol):
    """Durable job and validated-result interface, replaceable by Postgres."""

    def create_job(self, event: Event) -> bool:
        """Insert a pending job; return false when Request ID already exists."""

    def load_event(self, request_id: str) -> Event:
        """Load the immutable request associated with an idempotency key."""

    def load_result(self, request_id: str) -> OrchestrationResult | None:
        """Return a previously completed result, if any."""

    def claim_job(self, request_id: str) -> bool:
        """Atomically claim a pending job for one worker."""

    def complete_job(
        self,
        request_id: str,
        result: OrchestrationResult,
        escalations: tuple[EscalationRecord, ...],
    ) -> None:
        """Atomically persist validated output and mark the job complete."""

    def record_retry(self, request_id: str, error: str) -> int:
        """Increment attempt count and save a sanitized retry reason."""

    def fail_job(self, request_id: str, error: str) -> None:
        """Mark a job as permanently failed after retry exhaustion."""

    def job_status(self, request_id: str) -> str:
        """Return the persisted job lifecycle state."""

    def recover_jobs(self) -> tuple[str, ...]:
        """Reset interrupted jobs and return their IDs for queue recovery."""


class Queue(Protocol):
    """Delayed job transport interface, replaceable by Redis/Arq."""

    def enqueue(self, request_id: str, delay_seconds: float = 0) -> None:
        """Enqueue a job by Request ID, optionally delayed for backoff."""

    def dequeue(self, now: datetime) -> str | None:
        """Return one ready Request ID or none when no job is ready."""


class Clock(Protocol):
    """Injectable UTC and monotonic clocks for deadlines and time budgets."""

    def now(self) -> datetime:
        """Return timezone-aware current time."""

    def monotonic(self) -> float:
        """Return a monotonic reading for elapsed-time calculations."""
