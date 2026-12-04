"""SQL-backed override request projections. @req REQ-011"""

from __future__ import annotations

from typing import Any, cast

from sqlalchemy import Table, create_engine, select, update
from sqlalchemy.engine import CursorResult, Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.identity.exceptions import (
    OverrideRequest,
    OverrideRequestStore,
    SignedExceptionRecord,
)
from app.identity.models import OverrideRequestRow


class SQLAlchemyOverrideRequestStore(OverrideRequestStore):
    """Durable Tier 1 request store; SQLite schema creation is Tier 0 test-only."""

    SQLITE_WARNING = "NOT FOR PRODUCTION"

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def for_sqlite(cls, database_path: str) -> SQLAlchemyOverrideRequestStore:
        """Create a Tier 0 SQLite adapter for local development and tests."""
        return cls(create_engine(f"sqlite:///{database_path}"))

    def create_schema(self) -> None:
        """Create the table only on SQLite; production uses the Alembic migration."""
        if self._engine.dialect.name != "sqlite":
            raise RuntimeError("Tier 1 override schema must be managed by Alembic")
        table = cast(Table, OverrideRequestRow.__table__)
        table.create(self._engine, checkfirst=True)

    def create(self, request: OverrideRequest) -> None:
        """Persist a pending request once; signed ledger entries remain authoritative."""
        try:
            with self._sessions.begin() as session:
                session.add(
                    OverrideRequestRow(
                        request_id=request.request_id,
                        status=request.status,
                        request_payload=request.model_dump(mode="json"),
                        requested_at=request.requested_at,
                    )
                )
        except IntegrityError as error:
            raise ValueError("override request ID already exists") from error

    def get(self, request_id: str) -> OverrideRequest | None:
        """Load a lifecycle projection and verify its indexed status matches the payload."""
        with self._sessions() as session:
            row = session.get(OverrideRequestRow, request_id)
            return _request(row) if row is not None else None

    def list_all(self) -> tuple[OverrideRequest, ...]:
        """Load requests in deterministic creation order."""
        with self._sessions() as session:
            rows = session.scalars(
                select(OverrideRequestRow).order_by(
                    OverrideRequestRow.requested_at,
                    OverrideRequestRow.request_id,
                )
            )
            return tuple(_request(row) for row in rows)

    def set_approved(
        self,
        request_id: str,
        signed_exception: SignedExceptionRecord,
    ) -> OverrideRequest:
        """Compare-and-set a pending request to its signed approved projection."""
        with self._sessions.begin() as session:
            row = session.get(OverrideRequestRow, request_id, with_for_update=True)
            if row is None:
                raise KeyError("override request does not exist")
            request = _request(row)
            if request.status != "pending":
                raise ValueError("override request is not pending")
            approved = request.model_copy(
                update={"status": "approved", "signed_exception": signed_exception}
            )
            result = cast(
                CursorResult[Any],
                session.execute(
                    update(OverrideRequestRow)
                    .where(
                        OverrideRequestRow.request_id == request_id,
                        OverrideRequestRow.status == "pending",
                    )
                    .values(
                        status="approved",
                        request_payload=approved.model_dump(mode="json"),
                    )
                ),
            )
            if result.rowcount != 1:
                raise ValueError("override request is not pending")
            return approved

    def set_expired(self, request_id: str) -> OverrideRequest:
        """Mark an active projection expired without removing its signed history."""
        with self._sessions.begin() as session:
            row = session.get(OverrideRequestRow, request_id, with_for_update=True)
            if row is None:
                raise KeyError("override request does not exist")
            request = _request(row)
            if request.status == "expired":
                return request
            expired = request.model_copy(update={"status": "expired"})
            result = cast(
                CursorResult[Any],
                session.execute(
                    update(OverrideRequestRow)
                    .where(
                        OverrideRequestRow.request_id == request_id,
                        OverrideRequestRow.status.in_(("pending", "approved")),
                    )
                    .values(
                        status="expired",
                        request_payload=expired.model_dump(mode="json"),
                    )
                ),
            )
            if result.rowcount != 1:
                raise RuntimeError("override request status changed during expiry")
            return expired


def _request(row: OverrideRequestRow) -> OverrideRequest:
    request = OverrideRequest.model_validate(row.request_payload)
    if request.request_id != row.request_id or request.status != row.status:
        raise ValueError("stored override request projection is inconsistent")
    return request
