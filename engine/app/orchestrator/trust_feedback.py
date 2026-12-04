"""Workspace-scoped, append-only human feedback for precision tracking. @req REQ-030"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.memory.models import BlackboardBase, TrustFeedbackRow, TrustFindingRegistry

FeedbackKind = Literal["false_positive", "accepted_risk"]


class UnknownTrustFinding(LookupError):
    """Raised when feedback refers to a finding not registered in this workspace."""


class TrustFindingConflict(ValueError):
    """Raised when an immutable finding ID is reused for another control."""


class FeedbackRecord(BaseModel):
    """Persisted human feedback attributed to an authenticated principal ID."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    feedback_id: str = Field(min_length=1, max_length=100)
    workspace_id: str = Field(min_length=1, max_length=200)
    finding_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(min_length=1, max_length=100)
    feedback: FeedbackKind
    reason: str = Field(min_length=1, max_length=4000)
    principal_id: str = Field(min_length=1, max_length=500)
    recorded_at: datetime


class TrustFeedbackStore(Protocol):
    """Append-only feedback and finding-index storage contract."""

    def register_findings(
        self,
        workspace_id: str,
        findings: Sequence[tuple[str, str]],
    ) -> None:
        """Register immutable finding/control pairs before enabling feedback."""

    def record_feedback(
        self,
        workspace_id: str,
        finding_id: str,
        feedback: FeedbackKind,
        reason: str,
        principal_id: str,
    ) -> FeedbackRecord:
        """Append one human label and resolve its control ID from trusted storage."""

    def false_positive_rates(self, workspace_id: str) -> dict[str, float]:
        """Return rates from each finding's latest feedback label in this workspace."""


class SQLAlchemyTrustFeedbackStore:
    """Append-only SQL store; SQLite mode is Tier 0 and NOT FOR PRODUCTION."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def for_sqlite(cls, database_path: str) -> SQLAlchemyTrustFeedbackStore:
        """Create an explicitly Tier 0 SQLite adapter for local development and tests."""
        engine = create_engine(f"sqlite:///{database_path}")
        return cls(engine)

    def create_schema(self) -> None:
        """Create Tier 0 tables only; PostgreSQL uses Alembic migration 0003."""
        if self._engine.dialect.name != "sqlite":
            raise RuntimeError("Tier 1 feedback schemas must be managed by Alembic")
        BlackboardBase.metadata.create_all(self._engine)

    def register_findings(
        self,
        workspace_id: str,
        findings: Sequence[tuple[str, str]],
    ) -> None:
        """Persist only finding ID/control mappings, never claims or evidence snippets."""
        with self._sessions.begin() as session:
            self._set_workspace(session, workspace_id)
            for finding_id, control_id in findings:
                row = session.get(TrustFindingRegistry, (workspace_id, finding_id))
                if row is not None:
                    if row.control_id != control_id:
                        raise TrustFindingConflict(
                            "finding ID is already registered to another control"
                        )
                    continue
                session.add(
                    TrustFindingRegistry(
                        workspace_id=workspace_id,
                        finding_id=finding_id,
                        control_id=control_id,
                    )
                )

    def record_feedback(
        self,
        workspace_id: str,
        finding_id: str,
        feedback: FeedbackKind,
        reason: str,
        principal_id: str,
    ) -> FeedbackRecord:
        """Append feedback; control ID is looked up rather than accepted from the client."""
        with self._sessions.begin() as session:
            self._set_workspace(session, workspace_id)
            finding = session.get(TrustFindingRegistry, (workspace_id, finding_id))
            if finding is None:
                raise UnknownTrustFinding("finding is not registered in this workspace")
            row = TrustFeedbackRow(
                workspace_id=workspace_id,
                finding_id=finding_id,
                control_id=finding.control_id,
                feedback=feedback,
                reason=reason,
                principal_id=principal_id,
                recorded_at=datetime.now(UTC),
            )
            session.add(row)
            session.flush()
            return FeedbackRecord(
                feedback_id=str(row.id),
                workspace_id=row.workspace_id,
                finding_id=row.finding_id,
                control_id=row.control_id,
                feedback=feedback,
                reason=row.reason,
                principal_id=row.principal_id,
                recorded_at=row.recorded_at,
            )

    def false_positive_rates(self, workspace_id: str) -> dict[str, float]:
        """Calculate control rates from the latest human label per finding."""
        with self._sessions() as session:
            self._set_workspace(session, workspace_id)
            rows = session.scalars(
                select(TrustFeedbackRow)
                .where(TrustFeedbackRow.workspace_id == workspace_id)
                .order_by(TrustFeedbackRow.id)
            )
            latest_by_finding: dict[str, TrustFeedbackRow] = {}
            for row in rows:
                latest_by_finding[row.finding_id] = row

        counts: dict[str, list[int]] = {}
        for row in latest_by_finding.values():
            totals = counts.setdefault(row.control_id, [0, 0])
            totals[0] += 1
            if row.feedback == "false_positive":
                totals[1] += 1
        return {
            control_id: false_positives / total
            for control_id, (total, false_positives) in counts.items()
        }

    def _set_workspace(self, session: Session, workspace_id: str) -> None:
        if self._engine.dialect.name == "postgresql":
            session.execute(
                text("SELECT set_config('sdlc.workspace_id', :workspace_id, true)"),
                {"workspace_id": workspace_id},
            )
