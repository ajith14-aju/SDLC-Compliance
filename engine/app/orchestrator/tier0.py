"""NOT FOR PRODUCTION: SQLite job store and in-process retry queue. @req REQ-008"""

from __future__ import annotations

import heapq
import json
import logging
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from app.orchestrator.budgets import OrchestrationLimits
from app.orchestrator.contracts import (
    EscalationRecord,
    Event,
    OrchestrationResult,
)
from app.orchestrator.engine import OrchestrationEngine
from app.orchestrator.interfaces import Clock, Queue, Store

logger = logging.getLogger(__name__)


class JobReceipt(BaseModel):
    """Submission response keyed by the idempotent Request ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    queued: bool
    result: OrchestrationResult | None = None


class SQLiteStore:
    """NOT FOR PRODUCTION: durable Tier 0 job and validated-result store."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS orchestration_jobs (
                    request_id TEXT PRIMARY KEY,
                    event_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_json TEXT,
                    escalations_json TEXT NOT NULL DEFAULT '[]',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT
                )
                """
            )

    def create_job(self, event: Event) -> bool:
        """Insert a pending event and reject Request ID reuse for different input."""
        event_json = event.model_dump_json()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO orchestration_jobs (request_id, event_json, status)
                VALUES (?, ?, 'pending')
                """,
                (event.request_id, event_json),
            )
            if cursor.rowcount == 1:
                return True
            row = connection.execute(
                "SELECT event_json FROM orchestration_jobs WHERE request_id = ?",
                (event.request_id,),
            ).fetchone()
        if row is None:
            raise RuntimeError("idempotent job insert did not produce a readable row")
        if row["event_json"] != event_json:
            raise ValueError("Request ID was reused for a different event payload")
        return False

    def load_event(self, request_id: str) -> Event:
        """Load the immutable event for one queued Request ID."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT event_json FROM orchestration_jobs WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown orchestration request {request_id}")
        return Event.model_validate_json(row["event_json"])

    def load_result(self, request_id: str) -> OrchestrationResult | None:
        """Return the committed result when the job has completed."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_json FROM orchestration_jobs WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown orchestration request {request_id}")
        if row["result_json"] is None:
            return None
        return OrchestrationResult.model_validate_json(row["result_json"])

    def claim_job(self, request_id: str) -> bool:
        """Claim a pending job atomically so duplicate queue messages are harmless."""
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE orchestration_jobs SET status = 'running'
                WHERE request_id = ? AND status = 'pending'
                """,
                (request_id,),
            )
            return cursor.rowcount == 1

    def complete_job(
        self,
        request_id: str,
        result: OrchestrationResult,
        escalations: tuple[EscalationRecord, ...],
    ) -> None:
        """Atomically persist validated result and escalation records."""
        if result.request_id != request_id:
            raise ValueError("result Request ID does not match the stored job")
        result_json = result.model_dump_json()
        escalation_json = json.dumps(
            [record.model_dump(mode="json") for record in escalations],
            sort_keys=True,
            separators=(",", ":"),
        )
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE orchestration_jobs
                SET status = 'complete', result_json = ?, escalations_json = ?, last_error = NULL
                WHERE request_id = ? AND status = 'running'
                """,
                (result_json, escalation_json, request_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("only a claimed orchestration job can be completed")

    def record_retry(self, request_id: str, error: str) -> int:
        """Increment retry count and store only a safe error category."""
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE orchestration_jobs
                SET attempts = attempts + 1, status = 'pending', last_error = ?
                WHERE request_id = ? AND status = 'running'
                """,
                (error[:200], request_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("only a running orchestration job can be retried")
            row = connection.execute(
                "SELECT attempts FROM orchestration_jobs WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise RuntimeError("retry attempt count was not persisted")
        return int(row["attempts"])

    def fail_job(self, request_id: str, error: str) -> None:
        """Mark an exhausted job as failed with a sanitized error category."""
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE orchestration_jobs SET status = 'failed', last_error = ?
                WHERE request_id = ? AND status = 'pending'
                """,
                (error[:200], request_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("only a pending orchestration job can be failed")

    def job_status(self, request_id: str) -> str:
        """Return pending, running, complete, or failed."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status FROM orchestration_jobs WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"unknown orchestration request {request_id}")
        return str(row["status"])

    def recover_jobs(self) -> tuple[str, ...]:
        """Recover pending/interrupted jobs after a single-worker process restart."""
        with self._connect() as connection:
            connection.execute(
                "UPDATE orchestration_jobs SET status = 'pending' WHERE status = 'running'"
            )
            rows = connection.execute(
                "SELECT request_id FROM orchestration_jobs WHERE status = 'pending'"
            ).fetchall()
        return tuple(str(row["request_id"]) for row in rows)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a row-addressable SQLite connection."""
        connection = sqlite3.connect(self._path, timeout=30)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()


class InProcessQueue:
    """NOT FOR PRODUCTION: process-local queue with delayed retry support."""

    def __init__(self) -> None:
        self._ready: list[tuple[float, int, str]] = []
        self._counter = 0
        self._lock = threading.Lock()

    def enqueue(self, request_id: str, delay_seconds: float = 0) -> None:
        """Schedule a Request ID for immediate or delayed execution."""
        if delay_seconds < 0:
            raise ValueError("queue delay cannot be negative")
        ready_at = datetime.now().timestamp() + delay_seconds
        with self._lock:
            self._counter += 1
            heapq.heappush(self._ready, (ready_at, self._counter, request_id))

    def dequeue(self, now: datetime) -> str | None:
        """Return the earliest ready job using the injected worker clock."""
        if now.tzinfo is None:
            raise ValueError("queue clock must return timezone-aware datetimes")
        with self._lock:
            if not self._ready or self._ready[0][0] > now.timestamp():
                return None
            return heapq.heappop(self._ready)[2]


@dataclass(frozen=True, slots=True)
class Worker:
    """Queue consumer; council and model state are injected, never stored here."""

    store: Store
    queue: Queue
    engine: OrchestrationEngine
    clock: Clock
    limits: OrchestrationLimits

    def submit(self, event: Event) -> JobReceipt:
        """Persist then enqueue an event, deduplicating by Request ID."""
        created = self.store.create_job(event)
        if created:
            self.queue.enqueue(event.request_id)
        else:
            status = self.store.job_status(event.request_id)
            if status == "pending":
                self.queue.enqueue(event.request_id)
        status = self.store.job_status(event.request_id)
        return JobReceipt(
            request_id=event.request_id,
            queued=status in {"pending", "running"},
            result=self.store.load_result(event.request_id),
        )

    def recover(self) -> int:
        """Requeue persisted pending and interrupted work after process restart."""
        request_ids = self.store.recover_jobs()
        for request_id in request_ids:
            self.queue.enqueue(request_id)
        return len(request_ids)

    def run_once(self) -> bool:
        """Process one ready job; return false when the queue has no ready work."""
        request_id = self.queue.dequeue(self.clock.now())
        if request_id is None:
            return False
        if not self.store.claim_job(request_id):
            return True
        try:
            event = self.store.load_event(request_id)
            result = self.engine.run(event)
            validated_result = OrchestrationResult.model_validate(result.model_dump())
            self.store.complete_job(
                request_id,
                validated_result,
                validated_result.escalations,
            )
            return True
        except Exception as error:
            error_type = type(error).__name__
            attempt = self.store.record_retry(request_id, error_type)
            logger.warning(
                "orchestration job attempt failed",
                extra={
                    "request_id": request_id,
                    "attempt": attempt,
                    "error_type": error_type,
                },
            )
            if attempt <= self.limits.max_retries:
                self.queue.enqueue(request_id, self.limits.backoff(attempt))
            else:
                self.store.fail_job(request_id, error_type)
                logger.error(
                    "orchestration job exhausted retries",
                    extra={"request_id": request_id, "error_type": error_type},
                )
            return True
