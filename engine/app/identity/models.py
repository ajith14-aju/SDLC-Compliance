"""Database models for durable identity and approval projections. @req REQ-011"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, CheckConstraint, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.memory.models import BlackboardBase


class OverrideRequestRow(BlackboardBase):
    """Mutable lookup projection backed by immutable signed ledger events."""

    __tablename__ = "override_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'expired')",
            name="ck_override_request_status",
        ),
    )

    request_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    request_payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
