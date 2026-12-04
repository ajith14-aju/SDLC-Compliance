"""SQLAlchemy models for isolated and central blackboard versions. @req REQ-020"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class BlackboardBase(DeclarativeBase):
    """Declarative base for blackboard storage."""


class BlackboardVersion(BlackboardBase):
    """Private council version row; PostgreSQL RLS isolates its namespace."""

    __tablename__ = "blackboard_versions"
    __table_args__ = (
        UniqueConstraint("scope", "namespace_id", "version_number"),
        CheckConstraint("scope = 'private'"),
        Index("ix_private_blackboard_lookup", "scope", "namespace_id", "version_number"),
        Index("ix_private_blackboard_created_at", "scope", "namespace_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    namespace_id: Mapped[str] = mapped_column(String(200), nullable=False)
    council_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(200), nullable=False)
    reason: Mapped[str] = mapped_column(String(2000), nullable=False)
    evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    changes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ledger_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)


class CentralBlackboardVersion(BlackboardBase):
    """Project-truth version row; council role is read-only on this table."""

    __tablename__ = "central_blackboard_versions"
    __table_args__ = (
        UniqueConstraint("scope", "namespace_id", "version_number"),
        CheckConstraint("scope = 'central'"),
        Index("ix_central_blackboard_lookup", "scope", "namespace_id", "version_number"),
        Index("ix_central_blackboard_created_at", "scope", "namespace_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    namespace_id: Mapped[str] = mapped_column(String(200), nullable=False)
    council_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(200), nullable=False)
    reason: Mapped[str] = mapped_column(String(2000), nullable=False)
    evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    changes: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ledger_ref: Mapped[str | None] = mapped_column(String(300), nullable=True)


class BlackboardRetention(BlackboardBase):
    """Per-council configuration for retained private version depth."""

    __tablename__ = "blackboard_retention"

    council_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    retention_depth: Mapped[int] = mapped_column(Integer, nullable=False)


class BlackboardWriteRejection(BlackboardBase):
    """Append-only audit record for a rejected council proposal."""

    __tablename__ = "blackboard_write_rejections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    council_id: Mapped[str] = mapped_column(String(100), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(200), nullable=False)
    rejection_code: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class TrustFindingRegistry(BlackboardBase):
    """Workspace-scoped immutable feedback index. @req REQ-030"""

    __tablename__ = "trust_finding_registry"
    __table_args__ = (
        CheckConstraint("length(trim(control_id)) > 0"),
        UniqueConstraint(
            "workspace_id",
            "finding_id",
            "control_id",
            name="uq_trust_finding_registry_workspace_finding_control",
        ),
        Index("ix_trust_finding_registry_control", "workspace_id", "control_id"),
    )

    workspace_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(200), primary_key=True)
    control_id: Mapped[str] = mapped_column(String(100), nullable=False)


class TrustFeedbackRow(BlackboardBase):
    """Append-only human feedback used for per-control precision metrics. @req REQ-030"""

    __tablename__ = "trust_feedback"
    __table_args__ = (
        CheckConstraint("feedback IN ('false_positive', 'accepted_risk')"),
        CheckConstraint("length(trim(reason)) > 0"),
        ForeignKeyConstraint(
            ["workspace_id", "finding_id", "control_id"],
            [
                "trust_finding_registry.workspace_id",
                "trust_finding_registry.finding_id",
                "trust_finding_registry.control_id",
            ],
            ondelete="RESTRICT",
        ),
        Index("ix_trust_feedback_workspace_finding", "workspace_id", "finding_id", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[str] = mapped_column(String(200), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(200), nullable=False)
    control_id: Mapped[str] = mapped_column(String(100), nullable=False)
    feedback: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(String(4000), nullable=False)
    principal_id: Mapped[str] = mapped_column(String(500), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
