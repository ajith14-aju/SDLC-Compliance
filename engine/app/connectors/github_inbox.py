"""SQL-backed GitHub delivery replay protection. @req REQ-031"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import Table, create_engine, or_, update
from sqlalchemy.engine import CursorResult, Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.connectors.github_app import (
    WebhookDelivery,
    WebhookReplayConflict,
    WebhookState,
)
from app.connectors.models import GitHubWebhookDeliveryRow
from app.orchestrator.contracts import Event


class SQLAlchemyGitHubWebhookInbox:
    """Durable Postgres inbox; SQLite schema creation is Tier 0 test-only."""

    SQLITE_WARNING = "NOT FOR PRODUCTION"

    def __init__(
        self,
        engine: Engine,
        *,
        processing_lease_seconds: int = 300,
    ) -> None:
        if processing_lease_seconds < 1:
            raise ValueError("webhook processing lease must be positive")
        self._engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)
        self._processing_lease = timedelta(seconds=processing_lease_seconds)

    @classmethod
    def for_sqlite(cls, database_path: str) -> SQLAlchemyGitHubWebhookInbox:
        """Create a Tier 0 SQLite adapter for local development and tests."""
        return cls(create_engine(f"sqlite:///{database_path}"))

    def create_schema(self) -> None:
        """Create the inbox table only on SQLite; production uses the Alembic migration."""
        if self._engine.dialect.name != "sqlite":
            raise RuntimeError("Tier 1 webhook inbox schema must be managed by Alembic")
        table = cast(Table, GitHubWebhookDeliveryRow.__table__)
        table.create(self._engine, checkfirst=True)

    def receive(
        self,
        delivery_id: str,
        payload_sha256: str,
        event: Event | None,
    ) -> tuple[WebhookDelivery, bool]:
        """Append one normalized delivery, detecting changed-body ID replays."""
        if not delivery_id.strip() or len(delivery_id) > 200:
            raise ValueError("invalid GitHub delivery ID")
        if len(payload_sha256) != 64 or any(
            character not in "0123456789abcdef" for character in payload_sha256
        ):
            raise ValueError("invalid GitHub payload digest")
        event_payload = event.model_dump(mode="json") if event is not None else None
        try:
            with self._sessions.begin() as session:
                row = GitHubWebhookDeliveryRow(
                    delivery_id=delivery_id,
                    payload_sha256=payload_sha256,
                    event_payload=event_payload,
                    status="pending",
                    received_at=datetime.now(UTC),
                )
                session.add(row)
                session.flush()
                return _delivery(row), True
        except IntegrityError:
            with self._sessions() as session:
                prior = session.get(GitHubWebhookDeliveryRow, delivery_id)
                if prior is None:
                    raise
                if prior.payload_sha256 != payload_sha256:
                    raise WebhookReplayConflict(
                        "GitHub delivery ID was replayed with different content"
                    ) from None
                return _delivery(prior), False

    def claim(self, delivery_id: str) -> bool:
        """Claim a pending or lease-expired delivery using one atomic update."""
        now = datetime.now(UTC)
        expired_claim = (GitHubWebhookDeliveryRow.status == "processing") & (
            GitHubWebhookDeliveryRow.claimed_at <= now - self._processing_lease
        )
        with self._sessions.begin() as session:
            result = cast(
                CursorResult[Any],
                session.execute(
                    update(GitHubWebhookDeliveryRow)
                    .where(
                        GitHubWebhookDeliveryRow.delivery_id == delivery_id,
                        or_(
                            GitHubWebhookDeliveryRow.status == "pending",
                            expired_claim,
                        ),
                    )
                    .values(status="processing", claimed_at=now, completed_at=None)
                ),
            )
            return bool(result.rowcount == 1)

    def complete(self, delivery_id: str) -> None:
        """Mark a claimed delivery complete after idempotent orchestrator acceptance."""
        with self._sessions.begin() as session:
            result = cast(
                CursorResult[Any],
                session.execute(
                    update(GitHubWebhookDeliveryRow)
                    .where(
                        GitHubWebhookDeliveryRow.delivery_id == delivery_id,
                        GitHubWebhookDeliveryRow.status == "processing",
                    )
                    .values(status="completed", completed_at=datetime.now(UTC))
                ),
            )
            if result.rowcount != 1:
                raise RuntimeError("only a claimed GitHub delivery can be completed")

    def release(self, delivery_id: str) -> None:
        """Return a failed dispatch to pending for a safe GitHub redelivery."""
        with self._sessions.begin() as session:
            session.execute(
                update(GitHubWebhookDeliveryRow)
                .where(
                    GitHubWebhookDeliveryRow.delivery_id == delivery_id,
                    GitHubWebhookDeliveryRow.status == "processing",
                )
                .values(status="pending", claimed_at=None)
            )


def _delivery(row: GitHubWebhookDeliveryRow) -> WebhookDelivery:
    event = Event.model_validate(row.event_payload) if row.event_payload is not None else None
    return WebhookDelivery(
        delivery_id=row.delivery_id,
        payload_sha256=row.payload_sha256,
        event=event,
        state=cast(WebhookState, row.status),
    )
