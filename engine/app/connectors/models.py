"""Database models for server connector state. @req REQ-031"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.memory.models import BlackboardBase


class GitHubWebhookDeliveryRow(BlackboardBase):
    """Replay/idempotency record containing normalized event data, never raw webhook bodies."""

    __tablename__ = "github_webhook_deliveries"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'processing', 'completed')",
            name="ck_github_webhook_delivery_status",
        ),
    )

    delivery_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    event_payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
