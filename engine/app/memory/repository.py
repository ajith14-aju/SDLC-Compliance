"""SQLAlchemy blackboard repository and Tier 0/Tier 1 store implementations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import rfc8785
from sqlalchemy import create_engine, delete, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.memory.models import (
    BlackboardBase,
    BlackboardRetention,
    BlackboardVersion,
    BlackboardWriteRejection,
    CentralBlackboardVersion,
)
from app.memory.versioning import VersionPrunedError, apply_diff, create_diff

CENTRAL_NAMESPACE = "project"


@dataclass(frozen=True)
class CouncilPrincipal:
    """Verified in-process identity for one council agent."""

    council_id: str
    agent_id: str


@dataclass(frozen=True)
class Version:
    """Public immutable representation of a blackboard version."""

    namespace_id: str
    version_number: int
    created_at: datetime
    council_id: str | None
    actor_id: str
    reason: str
    evidence: tuple[str, ...]
    changes: dict[str, Any]
    snapshot: dict[str, Any] | None
    state: dict[str, Any]
    ledger_ref: str | None


class BlackboardStore(Protocol):
    """Storage API available to council-facing blackboard adapters."""

    def write_private(
        self, principal: CouncilPrincipal, what: dict[str, Any], why: str, evidence: tuple[str, ...]
    ) -> Version: ...

    def get_latest_private(self, principal: CouncilPrincipal) -> Version | None: ...

    def get_private_version(self, principal: CouncilPrincipal, version_number: int) -> Version: ...

    def diff_private(
        self, principal: CouncilPrincipal, from_version: int, to_version: int
    ) -> dict[str, Any]: ...

    def replay_private(self, principal: CouncilPrincipal, until_ts: datetime) -> dict[str, Any]: ...

    def get_latest_central(self) -> Version | None: ...

    def get_central_version(self, version_number: int) -> Version: ...

    def diff_central(self, from_version: int, to_version: int) -> dict[str, Any]: ...

    def replay_central(self, until_ts: datetime) -> dict[str, Any]: ...


class SQLAlchemyBlackboardRepository:
    """Repository implementing the common SQLite and PostgreSQL semantics."""

    def __init__(
        self,
        engine: Engine,
        *,
        snapshot_interval: int = 10,
        default_retention_depth: int = 100,
    ) -> None:
        if snapshot_interval < 1:
            raise ValueError("snapshot_interval must be positive")
        if default_retention_depth < 1:
            raise ValueError("default_retention_depth must be positive")
        self.engine = engine
        self._sessions = sessionmaker(engine, expire_on_commit=False)
        self.snapshot_interval = snapshot_interval
        self.default_retention_depth = default_retention_depth
        self.__central_writer_capability = object()

    def create_schema(self) -> None:
        """Create tables for Tier 0 use; production schemas use Alembic."""
        if self.engine.dialect.name != "sqlite":
            raise RuntimeError("Tier 1 schemas must be managed by Alembic migrations")
        BlackboardBase.metadata.create_all(self.engine)

    def write_private(
        self,
        principal: CouncilPrincipal,
        what: dict[str, Any],
        why: str,
        evidence: tuple[str, ...],
        ledger_ref: str | None = None,
    ) -> Version:
        """Append changes to the caller's isolated council namespace."""
        self._validate_reason_evidence(why, evidence)
        return self._append(
            "private",
            principal.council_id,
            principal.council_id,
            principal.agent_id,
            what,
            why,
            evidence,
            ledger_ref,
            principal.council_id,
        )

    def _append_central(
        self,
        *,
        council_id: str,
        actor_id: str,
        what: dict[str, Any],
        why: str,
        evidence: tuple[str, ...],
        capability: object | None = None,
        ledger_ref: str | None = None,
    ) -> Version:
        """Internal central append entry point; council API does not expose it."""
        if capability is not self.__central_writer_capability:
            raise PermissionError("only the central memory update agent may commit project truth")
        self._validate_reason_evidence(why, evidence)
        return self._append(
            "central",
            CENTRAL_NAMESPACE,
            council_id,
            actor_id,
            what,
            why,
            evidence,
            ledger_ref,
            None,
        )

    def _central_writer_token(self) -> object:
        """Return the private commit capability to the update-agent adapter."""
        return self.__central_writer_capability

    def _record_rejection(self, council_id: str, actor_id: str, rejection_code: str) -> None:
        """Append a rejection code without storing untrusted proposal contents."""
        with self._sessions.begin() as session:
            session.add(
                BlackboardWriteRejection(
                    council_id=council_id,
                    actor_id=actor_id,
                    rejection_code=rejection_code,
                    created_at=datetime.now(UTC),
                )
            )

    @staticmethod
    def _validate_reason_evidence(why: str, evidence: tuple[str, ...]) -> None:
        if not isinstance(why, str) or not why.strip():
            raise ValueError("a non-empty reason is required")
        if not evidence or any(not isinstance(item, str) or not item.strip() for item in evidence):
            raise ValueError("at least one non-empty evidence reference is required")

    def _append(
        self,
        scope: str,
        namespace_id: str,
        council_id: str | None,
        actor_id: str,
        what: dict[str, Any],
        why: str,
        evidence: tuple[str, ...],
        ledger_ref: str | None,
        rls_council_id: str | None,
    ) -> Version:
        if not isinstance(what, dict):
            raise ValueError("blackboard changes must be an object")
        rfc8785.dumps(what)
        with self._sessions.begin() as session:
            self._set_rls_council(session, rls_council_id)
            latest = self._latest_row(session, scope, namespace_id)
            current_state = (
                self._state_at(session, scope, namespace_id, latest.version_number)
                if latest is not None
                else {}
            )
            next_state = {**current_state, **what}
            number = 1 if latest is None else latest.version_number + 1
            snapshot = (
                next_state
                if number == 1 or number % self.snapshot_interval == 0 or ledger_ref is not None
                else None
            )
            model = self._model(scope)
            row = model(
                scope=scope,
                namespace_id=namespace_id,
                council_id=council_id,
                version_number=number,
                created_at=datetime.now(UTC),
                actor_id=actor_id,
                reason=why,
                evidence=list(evidence),
                changes=create_diff(current_state, next_state),
                snapshot=snapshot,
                ledger_ref=ledger_ref,
            )
            session.add(row)
            session.flush()
            if scope == "private":
                retention = session.get(BlackboardRetention, namespace_id)
                depth = self.default_retention_depth
                if retention is None:
                    session.add(
                        BlackboardRetention(
                            council_id=namespace_id,
                            retention_depth=self.default_retention_depth,
                        )
                    )
                else:
                    depth = retention.retention_depth
                self._prune_private(session, namespace_id, depth, number)
            return self._as_version(row, next_state)

    def get_latest_private(self, principal: CouncilPrincipal) -> Version | None:
        """Return the latest private version visible to the authenticated council."""
        with self._sessions() as session:
            self._set_rls_council(session, principal.council_id)
            row = self._latest_row(session, "private", principal.council_id)
            if row is None:
                return None
            state = self._state_at(session, "private", principal.council_id, row.version_number)
            return self._as_version(row, state)

    def get_private_version(self, principal: CouncilPrincipal, version_number: int) -> Version:
        """Return a version only from the authenticated council's private namespace."""
        return self._get_version(
            "private", principal.council_id, version_number, principal.council_id
        )

    def get_latest_central(self) -> Version | None:
        """Return the latest project-truth version."""
        with self._sessions() as session:
            row = self._latest_row(session, "central", CENTRAL_NAMESPACE)
            if row is None:
                return None
            state = self._state_at(session, "central", CENTRAL_NAMESPACE, row.version_number)
            return self._as_version(row, state)

    def get_central_version(self, version_number: int) -> Version:
        """Return an exact project-truth version."""
        return self._get_version("central", CENTRAL_NAMESPACE, version_number, None)

    def _get_version(
        self,
        scope: str,
        namespace_id: str,
        version_number: int,
        rls_council_id: str | None,
    ) -> Version:
        """Return an exact retained version or fail explicitly."""
        model = self._model(scope)
        with self._sessions() as session:
            self._set_rls_council(session, rls_council_id)
            row = session.scalar(
                select(model).where(
                    model.scope == scope,
                    model.namespace_id == namespace_id,
                    model.version_number == version_number,
                )
            )
            if row is None:
                raise VersionPrunedError(f"version {version_number} is unavailable")
            state = self._state_at(session, scope, namespace_id, version_number)
            return self._as_version(row, state)

    def diff_private(
        self, principal: CouncilPrincipal, from_version: int, to_version: int
    ) -> dict[str, Any]:
        """Return private state changes within the authenticated council namespace."""
        return self._diff(
            "private", principal.council_id, from_version, to_version, principal.council_id
        )

    def diff_central(self, from_version: int, to_version: int) -> dict[str, Any]:
        """Return project-truth state changes."""
        return self._diff("central", CENTRAL_NAMESPACE, from_version, to_version, None)

    def _diff(
        self,
        scope: str,
        namespace_id: str,
        from_version: int,
        to_version: int,
        rls_council_id: str | None,
    ) -> dict[str, Any]:
        """Return a state-level diff between two retained versions."""
        if from_version > to_version:
            raise ValueError("from_version must not exceed to_version")
        before = self._state_for(scope, namespace_id, from_version, rls_council_id)
        after = self._state_for(scope, namespace_id, to_version, rls_council_id)
        return create_diff(before, after)

    def replay_private(self, principal: CouncilPrincipal, until_ts: datetime) -> dict[str, Any]:
        """Replay the authenticated council's namespace to a timestamp."""
        return self._replay("private", principal.council_id, until_ts, principal.council_id)

    def replay_central(self, until_ts: datetime) -> dict[str, Any]:
        """Replay project truth to a timestamp."""
        return self._replay("central", CENTRAL_NAMESPACE, until_ts, None)

    def _replay(
        self, scope: str, namespace_id: str, until_ts: datetime, rls_council_id: str | None
    ) -> dict[str, Any]:
        """Replay the namespace to its latest event at or before an aware timestamp."""
        if until_ts.tzinfo is None or until_ts.utcoffset() is None:
            raise ValueError("replay timestamp must be timezone-aware")
        model = self._model(scope)
        with self._sessions() as session:
            self._set_rls_council(session, rls_council_id)
            row = session.scalar(
                select(model.version_number)
                .where(
                    model.scope == scope,
                    model.namespace_id == namespace_id,
                    model.created_at <= until_ts,
                )
                .order_by(model.version_number.desc())
                .limit(1)
            )
        return {} if row is None else self._state_for(scope, namespace_id, row, rls_council_id)

    def _state_for(
        self, scope: str, namespace_id: str, version_number: int, rls_council_id: str | None
    ) -> dict[str, Any]:
        with self._sessions() as session:
            self._set_rls_council(session, rls_council_id)
            return self._state_at(session, scope, namespace_id, version_number)

    def set_retention_depth(self, council_id: str, depth: int) -> None:
        """Set a council's private version retention depth and prune unpinned history."""
        if depth < 1:
            raise ValueError("retention depth must be positive")
        with self._sessions.begin() as session:
            self._set_rls_council(session, council_id)
            config = session.get(BlackboardRetention, council_id)
            if config is None:
                session.add(BlackboardRetention(council_id=council_id, retention_depth=depth))
            else:
                config.retention_depth = depth
            latest = self._latest_row(session, "private", council_id)
            if latest is None:
                return
            self._prune_private(session, council_id, depth, latest.version_number)

    @staticmethod
    def _prune_private(session: Session, council_id: str, depth: int, latest_version: int) -> None:
        """Prune old unpinned events while preserving the nearest replay snapshot."""
        floor = max(1, latest_version - depth + 1)
        baseline_snapshot = session.scalar(
            select(func.max(BlackboardVersion.version_number)).where(
                BlackboardVersion.scope == "private",
                BlackboardVersion.namespace_id == council_id,
                BlackboardVersion.version_number < floor,
                BlackboardVersion.snapshot.is_not(None),
            )
        )
        cutoff = floor if baseline_snapshot is None else baseline_snapshot
        session.execute(
            delete(BlackboardVersion).where(
                BlackboardVersion.scope == "private",
                BlackboardVersion.namespace_id == council_id,
                BlackboardVersion.version_number < cutoff,
                BlackboardVersion.ledger_ref.is_(None),
            )
        )

    def _state_at(
        self, session: Session, scope: str, namespace_id: str, version_number: int
    ) -> dict[str, Any]:
        model = self._model(scope)
        rows = list(
            session.scalars(
                select(model)
                .where(
                    model.scope == scope,
                    model.namespace_id == namespace_id,
                    model.version_number <= version_number,
                )
                .order_by(model.version_number)
            )
        )
        if not rows or rows[-1].version_number != version_number:
            raise VersionPrunedError(f"version {version_number} is unavailable")
        snapshot_index = next(
            (index for index in range(len(rows) - 1, -1, -1) if rows[index].snapshot is not None),
            None,
        )
        if snapshot_index is None:
            raise VersionPrunedError(f"no retained snapshot for version {version_number}")
        state = dict(rows[snapshot_index].snapshot or {})
        expected = rows[snapshot_index].version_number + 1
        for row in rows[snapshot_index + 1 :]:
            if row.version_number != expected:
                raise VersionPrunedError(f"history before version {row.version_number} was pruned")
            state = apply_diff(state, row.changes)
            expected += 1
        return state

    @classmethod
    def _latest_row(cls, session: Session, scope: str, namespace_id: str) -> Any:
        model = cls._model(scope)
        return session.scalar(
            select(model)
            .where(
                model.scope == scope,
                model.namespace_id == namespace_id,
            )
            .order_by(model.version_number.desc())
            .limit(1)
        )

    @staticmethod
    def _model(scope: str) -> Any:
        """Return the physical table for a validated blackboard scope."""
        if scope == "private":
            return BlackboardVersion
        if scope == "central":
            return CentralBlackboardVersion
        raise ValueError(f"unknown blackboard scope {scope!r}")

    def _set_rls_council(self, session: Session, council_id: str | None) -> None:
        """Set a transaction-local PostgreSQL namespace used by private-table RLS."""
        if council_id is not None and self.engine.dialect.name == "postgresql":
            session.execute(
                text("SELECT set_config('sdlc.council_id', :council_id, true)"),
                {"council_id": council_id},
            )

    @staticmethod
    def _as_version(row: Any, state: dict[str, Any]) -> Version:
        created_at = row.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        return Version(
            namespace_id=row.namespace_id,
            version_number=row.version_number,
            created_at=created_at,
            council_id=row.council_id,
            actor_id=row.actor_id,
            reason=row.reason,
            evidence=tuple(row.evidence),
            changes=dict(row.changes),
            snapshot=None if row.snapshot is None else dict(row.snapshot),
            state=state,
            ledger_ref=row.ledger_ref,
        )


class Tier0SQLiteStore(SQLAlchemyBlackboardRepository):
    """NOT FOR PRODUCTION: SQLite implementation of blackboard store semantics."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self, path: str, **kwargs: Any) -> None:
        super().__init__(create_engine(f"sqlite:///{path}"), **kwargs)


class Tier1PostgresStore(SQLAlchemyBlackboardRepository):
    """PostgreSQL implementation; production roles and RLS are managed by Alembic."""

    def __init__(self, url: str, **kwargs: Any) -> None:
        if not url.startswith(("postgresql://", "postgresql+")):
            raise ValueError("Tier 1 store requires a PostgreSQL connection URL")
        super().__init__(create_engine(url), **kwargs)
