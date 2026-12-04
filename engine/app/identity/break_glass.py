"""Offline break-glass requests and idempotent central-ledger reconciliation. @req REQ-011"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.identity.exceptions import OverridePolicy, _require_human_session
from app.identity.principals import Role, VerifiedPrincipal
from app.identity.resolution import IdentityResolver
from app.identity.roles import AuthorizationError, require_permission, require_role
from app.json_types import JsonObject, validate_json_object
from app.ledger.hashchain import LedgerSink, VerifiedLedgerEntry


class ReadableLedger(LedgerSink, Protocol):
    """Signed ledger reader required for offline evidence and replay-safe reconciliation."""

    def read_verified_entries(self) -> tuple[VerifiedLedgerEntry, ...]:
        """Return verified entries from the complete append-only ledger."""


class BreakGlassRequestInput(BaseModel):
    """Offline request fields; author and outage evidence are resolved server-side."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    run_id: str = Field(min_length=1, max_length=200)
    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    reason: str = Field(min_length=1, max_length=4000)
    expires_at: datetime | None = None


class BreakGlassRequest(BaseModel):
    """Locally signed ledger request that never silently unblocks a gate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    run_id: str
    control_id: str
    author_principal_id: str
    requested_by: str
    reason: str
    requested_at: datetime
    expires_at: datetime
    failure_entry_hash: str
    local_entry_hash: str


class BreakGlassReconciliation(BaseModel):
    """Immutable central-ledger receipt for one offline break-glass request."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    local_entry_hash: str
    central_entry_hash: str
    status: str


class AuthorResolver(Protocol):
    """Trusted run lookup for the work author; request bodies cannot supply it."""

    def resolve_author(self, run_id: str) -> str | None:
        """Return a verified author principal ID for one run."""


class BreakGlassService:
    """Record authorized offline requests and reconcile them when central services recover."""

    def __init__(
        self,
        local_ledger: ReadableLedger,
        central_ledger: ReadableLedger,
        identities: IdentityResolver,
        policy: OverridePolicy,
        *,
        allowed_roles: tuple[Role, ...] = (
            "security_engineer",
            "release_manager",
            "platform_admin",
        ),
    ) -> None:
        self._local_ledger = local_ledger
        self._central_ledger = central_ledger
        self._identities = identities
        self._policy = policy
        self._allowed_roles = allowed_roles

    def request(
        self,
        payload: BreakGlassRequestInput,
        principal: VerifiedPrincipal,
        author_principal_id: str,
        *,
        now: datetime,
    ) -> BreakGlassRequest:
        """Append a locally signed request after a verified fail-closed gate outage."""
        _require_human_session(principal, now)
        if not author_principal_id or "@" in author_principal_id or "#" not in author_principal_id:
            raise ValueError("the run author must be a verified principal ID")
        require_permission(principal, "break_glass:invoke")
        require_role(principal, self._allowed_roles)
        requested_aliases = self._identities.alias_group(principal.principal_id, now=now)
        author_aliases = self._identities.alias_group(author_principal_id, now=now)
        if requested_aliases.intersection(author_aliases):
            raise AuthorizationError("the work author or linked account cannot request break-glass")
        failure_entry_hash = self._find_fail_closed_entry(
            payload.run_id,
            payload.control_id,
        )
        expires_at = payload.expires_at or (
            now + timedelta(seconds=self._policy.default_lifetime_seconds)
        )
        if expires_at <= now:
            raise ValueError("break-glass expiry must be in the future")
        if expires_at - now > timedelta(seconds=self._policy.maximum_lifetime_seconds):
            raise ValueError("break-glass expiry exceeds the policy maximum")
        request_id = str(uuid.uuid4())
        data: JsonObject = validate_json_object(
            {
                "request_id": request_id,
                "run_id": payload.run_id,
                "control_id": payload.control_id,
                "author_principal_id": author_principal_id,
                "requested_by": principal.principal_id,
                "reason": payload.reason,
                "requested_at": now.isoformat(),
                "expires_at": expires_at.isoformat(),
                "failure_entry_hash": failure_entry_hash,
                "policy_version": self._policy.version,
                "automatic_gate_bypass": False,
            }
        )
        local_hash = self._local_ledger.append(
            "break_glass_requested",
            data,
            now.isoformat(),
            actor=principal.principal_id,
            reasoning="Authorized human recorded a fail-closed emergency request offline.",
        )
        return BreakGlassRequest(
            request_id=request_id,
            run_id=payload.run_id,
            control_id=payload.control_id,
            author_principal_id=author_principal_id,
            requested_by=principal.principal_id,
            reason=payload.reason,
            requested_at=now,
            expires_at=expires_at,
            failure_entry_hash=failure_entry_hash,
            local_entry_hash=local_hash,
        )

    def reconcile(self, *, now: datetime) -> tuple[BreakGlassReconciliation, ...]:
        """Copy verified offline requests into the central ledger exactly once."""
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("reconciliation time must include a timezone")
        reconciled = _reconciled_local_hashes(self._central_ledger)
        receipts: list[BreakGlassReconciliation] = []
        for entry in self._local_ledger.read_verified_entries():
            record = json.loads(entry.canonical_record)
            data = _event_data(record, "break_glass_requested")
            if data is None:
                continue
            local_hash = entry.entry_hash
            request_id = data.get("request_id")
            expires_at_value = data.get("expires_at")
            if not isinstance(request_id, str) or not isinstance(expires_at_value, str):
                raise ValueError("offline break-glass event is missing required fields")
            if local_hash in reconciled:
                receipts.append(
                    BreakGlassReconciliation(
                        request_id=request_id,
                        local_entry_hash=local_hash,
                        central_entry_hash=reconciled[local_hash][0],
                        status=reconciled[local_hash][1],
                    )
                )
                continue
            expires_at = datetime.fromisoformat(expires_at_value.replace("Z", "+00:00"))
            if expires_at.tzinfo is None or expires_at.utcoffset() is None:
                raise ValueError("offline break-glass expiry must include a timezone")
            status = "expired" if expires_at <= now else "reconciled_pending_review"
            central_hash = self._central_ledger.append(
                "break_glass_reconciled",
                {
                    "request_id": request_id,
                    "offline_entry_hash": local_hash,
                    "offline_entry": record,
                    "reconciled_at": now.isoformat(),
                    "status": status,
                    "automatic_gate_bypass": False,
                },
                now.isoformat(),
                actor="system:break-glass-reconciliation",
                reasoning=(
                    "Reconcile verified offline emergency request; no gate bypass is implied."
                ),
            )
            reconciled[local_hash] = (central_hash, status)
            receipts.append(
                BreakGlassReconciliation(
                    request_id=request_id,
                    local_entry_hash=local_hash,
                    central_entry_hash=central_hash,
                    status=status,
                )
            )
        return tuple(receipts)

    def _find_fail_closed_entry(self, run_id: str, control_id: str) -> str:
        for entry in self._local_ledger.read_verified_entries():
            record = json.loads(entry.canonical_record)
            data = _event_data(record, "break_glass_required")
            if (
                data is not None
                and data.get("run_id") == run_id
                and data.get("control_id") == control_id
            ):
                return entry.entry_hash
        raise AuthorizationError("no recorded fail-closed gate outage matches this request")


def _event_data(record: object, event_type: str) -> dict[str, object] | None:
    if not isinstance(record, dict):
        return None
    payload = record.get("payload")
    if not isinstance(payload, dict) or payload.get("event_type") != event_type:
        return None
    data = payload.get("data")
    return data if isinstance(data, dict) else None


def _reconciled_local_hashes(ledger: ReadableLedger) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    for entry in ledger.read_verified_entries():
        record = json.loads(entry.canonical_record)
        data = _event_data(record, "break_glass_reconciled")
        if data is None:
            continue
        local_hash = data.get("offline_entry_hash")
        status = data.get("status")
        if not isinstance(local_hash, str) or not isinstance(status, str):
            raise ValueError("break-glass reconciliation entry is malformed")
        result[local_hash] = (entry.entry_hash, status)
    return result
