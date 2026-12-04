"""Only central-memory commit agent. Councils import this module never."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from threading import RLock
from typing import TYPE_CHECKING, Any

import rfc8785

from app.json_types import JsonObject
from app.ledger.hashchain import LedgerSink
from app.memory.repository import CENTRAL_NAMESPACE, SQLAlchemyBlackboardRepository, Version
from app.memory.versioning import canonical_version_hash, create_diff

if TYPE_CHECKING:
    from app.memory.validated_write import ValidatedProposal


class CentralMemoryUpdateAgent:
    """Commit validated proposals to project truth."""

    def __init__(
        self,
        repository: SQLAlchemyBlackboardRepository,
        *,
        ledger: LedgerSink | None = None,
    ) -> None:
        self._repository = repository
        self._ledger = ledger
        self._commit_lock = RLock()
        self.__repository_token = repository._central_writer_token()

    def commit(self, proposal: ValidatedProposal) -> Version:
        """Append one validated proposal; councils have no direct commit API."""
        with self._commit_lock:
            ledger_ref: str | None = None
            if self._ledger is not None:
                latest = self._repository.get_latest_central()
                current_state = {} if latest is None else latest.state
                next_state = {**current_state, **proposal.proposal.what}
                state_hash = hashlib.sha256(rfc8785.dumps(next_state)).hexdigest()
                next_version = 1 if latest is None else latest.version_number + 1
                changes = create_diff(current_state, next_state)
                version_hash = canonical_version_hash(
                    namespace_id=CENTRAL_NAMESPACE,
                    version_number=next_version,
                    council_id=proposal.council_id,
                    actor_id=proposal.actor_id,
                    reason=proposal.proposal.why,
                    evidence=proposal.proposal.evidence,
                    changes=changes,
                    state=next_state,
                )
                ledger_data: JsonObject = {
                    "namespace_id": CENTRAL_NAMESPACE,
                    "version_number": next_version,
                    "council_id": proposal.council_id,
                    "actor_id": proposal.actor_id,
                    "state_sha256": state_hash,
                    "version_sha256": version_hash,
                }
                ledger_ref = self._ledger.append(
                    "blackboard.central_version",
                    ledger_data,
                    datetime.now(UTC).isoformat(),
                    actor=proposal.actor_id,
                    reasoning=proposal.proposal.why,
                )
            return self._repository._append_central(
                council_id=proposal.council_id,
                actor_id=proposal.actor_id,
                what=proposal.proposal.what,
                why=proposal.proposal.why,
                evidence=proposal.proposal.evidence,
                capability=self.__repository_token,
                ledger_ref=ledger_ref,
            )

    def latest_central_state(self) -> dict[str, Any]:
        """Return the latest project-truth state to the validation boundary."""
        latest = self._repository.get_latest_central()
        return {} if latest is None else latest.state

    def record_rejection(self, council_id: str, actor_id: str, rejection_code: str) -> None:
        """Append rejection audit metadata without changing central truth."""
        self._repository._record_rejection(council_id, actor_id, rejection_code)
