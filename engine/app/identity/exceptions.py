"""Policy-bounded override requests and signed exception decisions. @req REQ-011"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from threading import RLock
from typing import Protocol

import rfc8785
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.identity.principals import Role, VerifiedPrincipal
from app.identity.resolution import IdentityResolver
from app.identity.roles import AuthorizationError, require_permission, require_role
from app.json_types import JsonObject, JsonValue, validate_json_object
from app.ledger.hashchain import LedgerSink
from app.ledger.signing import LocalDevSigner, Signer
from app.policy.models import ExceptionProjection, ExceptionRecord


class OverridePolicy(BaseModel):
    """Trusted, versioned limits for exception lifetime and approver roles."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str = Field(min_length=1, max_length=100)
    default_lifetime_seconds: int = Field(gt=0)
    maximum_lifetime_seconds: int = Field(gt=0)
    approver_roles: tuple[Role, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validates_lifetimes(self) -> OverridePolicy:
        if self.default_lifetime_seconds > self.maximum_lifetime_seconds:
            raise ValueError("default exception lifetime cannot exceed its maximum")
        return self

    @classmethod
    def from_yaml(cls, path: Path) -> OverridePolicy:
        """Load a trusted project policy file and validate its complete schema."""
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("override policy must contain a mapping")
        return cls.model_validate(loaded)


class OverrideRequestInput(BaseModel):
    """User-provided target, reason, and optional expiry; identity is server-derived."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    control_id: str | None = Field(default=None, pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    finding_id: str | None = Field(default=None, min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=4000)
    expires_at: datetime | None = None
    run_id: str | None = Field(default=None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def requires_exactly_one_target(self) -> OverrideRequestInput:
        if (self.control_id is None) == (self.finding_id is None):
            raise ValueError("provide exactly one finding_id or control_id")
        if self.expires_at is not None and (
            self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None
        ):
            raise ValueError("exception expiry must include a timezone")
        return self


class SignedExceptionRecord(BaseModel):
    """Canonical exception decision with an engine signature and ledger reference."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    payload_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    signed_payload: dict[str, JsonValue]
    key_id: str
    signature_base64: str
    ledger_entry_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class OverrideRequest(BaseModel):
    """Immutable override request plus its current derived lifecycle projection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    control_id: str | None = None
    finding_id: str | None = None
    run_id: str | None = None
    reason: str
    requested_by: str
    requested_at: datetime
    expires_at: datetime
    status: str = "pending"
    signed_exception: SignedExceptionRecord | None = None

    @model_validator(mode="after")
    def validates_request(self) -> OverrideRequest:
        if (self.control_id is None) == (self.finding_id is None):
            raise ValueError("override request requires exactly one control or finding")
        for value in (self.requested_at, self.expires_at):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("override timestamps must include a timezone")
        if self.expires_at <= self.requested_at:
            raise ValueError("override expiry must be after its request time")
        if self.status == "approved" and self.signed_exception is None:
            raise ValueError("approved override requires a signed exception")
        return self


class OverrideRequestStore(Protocol):
    """Persistence contract; production deployments provide a transactional store."""

    def create(self, request: OverrideRequest) -> None:
        """Persist a new immutable request unless its ID already exists."""

    def get(self, request_id: str) -> OverrideRequest | None:
        """Load one request projection by ID."""

    def list_all(self) -> tuple[OverrideRequest, ...]:
        """Return all request projections in stable creation order."""

    def set_approved(
        self,
        request_id: str,
        signed_exception: SignedExceptionRecord,
    ) -> OverrideRequest:
        """Atomically transition a pending request to approved."""

    def set_expired(self, request_id: str) -> OverrideRequest:
        """Atomically mark an unexpired pending/approved request as expired."""


class InMemoryOverrideRequestStore:
    """NOT FOR PRODUCTION: thread-safe override request store for tests."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self) -> None:
        self._lock = RLock()
        self._requests: dict[str, OverrideRequest] = {}

    def create(self, request: OverrideRequest) -> None:
        with self._lock:
            if request.request_id in self._requests:
                raise ValueError("override request ID already exists")
            self._requests[request.request_id] = request

    def get(self, request_id: str) -> OverrideRequest | None:
        with self._lock:
            return self._requests.get(request_id)

    def list_all(self) -> tuple[OverrideRequest, ...]:
        with self._lock:
            return tuple(self._requests.values())

    def set_approved(
        self,
        request_id: str,
        signed_exception: SignedExceptionRecord,
    ) -> OverrideRequest:
        with self._lock:
            request = self._require_pending(request_id)
            approved = request.model_copy(
                update={"status": "approved", "signed_exception": signed_exception}
            )
            self._requests[request_id] = approved
            return approved

    def set_expired(self, request_id: str) -> OverrideRequest:
        with self._lock:
            request = self._requests.get(request_id)
            if request is None:
                raise KeyError("override request does not exist")
            expired = request.model_copy(update={"status": "expired"})
            self._requests[request_id] = expired
            return expired

    def _require_pending(self, request_id: str) -> OverrideRequest:
        request = self._requests.get(request_id)
        if request is None:
            raise KeyError("override request does not exist")
        if request.status != "pending":
            raise ValueError("override request is not pending")
        return request


class OverrideService:
    """Create requests, authorize independent approvals, and enforce expiry on reads."""

    def __init__(
        self,
        policy: OverridePolicy,
        requests: OverrideRequestStore,
        signer: Signer,
        ledger: LedgerSink,
        identities: IdentityResolver,
    ) -> None:
        self._policy = policy
        self._requests = requests
        self._signer = signer
        self._ledger = ledger
        self._identities = identities
        self._lock = RLock()

    def request(
        self,
        payload: OverrideRequestInput,
        principal: VerifiedPrincipal,
        *,
        now: datetime,
    ) -> OverrideRequest:
        """Create a policy-bounded request, binding the requester to verified auth."""
        _require_human_session(principal, now)
        if principal.issuer is None or principal.subject is None:
            raise AuthorizationError("override requester identity must be issuer/subject verified")
        expires_at = payload.expires_at or (
            now + timedelta(seconds=self._policy.default_lifetime_seconds)
        )
        if expires_at <= now:
            raise ValueError("override expiry must be in the future")
        if expires_at - now > timedelta(seconds=self._policy.maximum_lifetime_seconds):
            raise ValueError("override expiry exceeds the policy maximum")
        request = OverrideRequest(
            request_id=str(uuid.uuid4()),
            control_id=payload.control_id,
            finding_id=payload.finding_id,
            run_id=payload.run_id,
            reason=payload.reason,
            requested_by=principal.principal_id,
            requested_at=now,
            expires_at=expires_at,
        )
        self._ledger.append(
            "override_requested",
            _request_data(request, self._policy.version),
            now.isoformat(),
            actor=principal.principal_id,
            reasoning="Verified human requested a time-bounded policy override.",
        )
        self._requests.create(request)
        return request

    def approve(
        self,
        request_id: str,
        principal: VerifiedPrincipal,
        *,
        now: datetime,
    ) -> OverrideRequest:
        """Sign an independently authorized exception and append it to the ledger."""
        _require_human_session(principal, now)
        with self._lock:
            request = self._get_and_expire(request_id, now)
            if request.status != "pending":
                raise AuthorizationError("only a pending override can be approved")
            if request.requested_by in self._identities.alias_group(
                principal.principal_id, now=now
            ):
                raise AuthorizationError("override requester or linked account cannot approve")
            if set(self._identities.alias_group(request.requested_by, now=now)).intersection(
                self._identities.alias_group(principal.principal_id, now=now)
            ):
                raise AuthorizationError("override requester or linked account cannot approve")
            require_permission(principal, "approval:write")
            approver_role = require_role(principal, self._policy.approver_roles)
            signed_payload = validate_json_object(
                {
                    "request_id": request.request_id,
                    "control_id": request.control_id,
                    "finding_id": request.finding_id,
                    "run_id": request.run_id,
                    "requested_by": request.requested_by,
                    "approver_id": principal.principal_id,
                    "approver_role": approver_role,
                    "reason": request.reason,
                    "requested_at": request.requested_at.isoformat(),
                    "expires_at": request.expires_at.isoformat(),
                    "policy_version": self._policy.version,
                    "approved_at": now.isoformat(),
                    "engine_key_id": self._signer.key_id,
                }
            )
            canonical_payload = rfc8785.dumps(signed_payload)
            signature = self._signer.sign(canonical_payload)
            payload_hash = hashlib.sha256(canonical_payload).hexdigest()
            signature_base64 = base64.b64encode(signature).decode("ascii")
            ledger_hash = self._ledger.append(
                "signed_exception",
                {
                    "payload": signed_payload,
                    "payload_hash": f"sha256:{payload_hash}",
                    "signature_base64": signature_base64,
                },
                now.isoformat(),
                actor=principal.principal_id,
                reasoning="Independent authorized principal approved an expiring override.",
            )
            signed_exception = SignedExceptionRecord(
                request_id=request.request_id,
                payload_hash=f"sha256:{payload_hash}",
                signed_payload=signed_payload,
                key_id=self._signer.key_id,
                signature_base64=signature_base64,
                ledger_entry_hash=ledger_hash,
            )
            return self._requests.set_approved(request.request_id, signed_exception)

    def get(self, request_id: str, *, now: datetime) -> OverrideRequest:
        """Return current status and record expiry before returning an expired request."""
        with self._lock:
            return self._get_and_expire(request_id, now)

    def projections(self, *, now: datetime) -> tuple[ExceptionProjection, ...]:
        """Return report-safe exception status, including expired and unverifiable records."""
        with self._lock:
            for request in self._requests.list_all():
                if request.status in {"pending", "approved"} and request.expires_at <= now:
                    self._expire(request, now)
            result: list[ExceptionProjection] = []
            for request in self._requests.list_all():
                signed = request.signed_exception
                signature_valid = signed is not None and self.verify(signed)
                effective = (
                    request.status == "approved" and request.expires_at > now and signature_valid
                )
                approver_id = (
                    str(signed.signed_payload["approver_id"]) if signed is not None else None
                )
                evidence_hash = (
                    signed.ledger_entry_hash
                    if signed is not None
                    else hashlib.sha256(request.request_id.encode("utf-8")).hexdigest()
                )
                result.append(
                    ExceptionProjection(
                        request_id=request.request_id,
                        control_id=request.control_id,
                        finding_id=request.finding_id,
                        requested_by=request.requested_by,
                        approver_id=approver_id,
                        reason=request.reason,
                        expires_at=request.expires_at,
                        status=request.status,  # type: ignore[arg-type]
                        evidence_ref=f"sha256:{evidence_hash}",
                        approval_signature=signed.signature_base64 if signed else None,
                        effective=effective,
                    )
                )
            return tuple(result)

    def policy_exception(
        self,
        *,
        finding_id: str | None,
        control_id: str,
        author_id: str | None,
        now: datetime,
    ) -> ExceptionRecord | None:
        """Return only a valid, active signed exception matching this finding or control."""
        projections = self.projections(now=now)
        for projection in projections:
            if not projection.effective:
                continue
            if projection.finding_id is not None and projection.finding_id != finding_id:
                continue
            if projection.finding_id is None and projection.control_id != control_id:
                continue
            if author_id is None or author_id != projection.requested_by:
                continue
            if projection.approver_id is None or projection.approver_id == author_id:
                continue
            return ExceptionRecord(
                reason=projection.reason,
                expiry=projection.expires_at.date(),
                requested_by=projection.requested_by,
                approver_id=projection.approver_id,
                expires_at=projection.expires_at,
                request_id=projection.request_id,
                finding_id=projection.finding_id,
                control_id=projection.control_id,
                approval_signature=projection.approval_signature,
                ledger_entry_hash=projection.evidence_ref,
            )
        return None

    def verify(self, record: SignedExceptionRecord) -> bool:
        """Verify canonical payload hash, key, and Ed25519 signature."""
        try:
            canonical = rfc8785.dumps(record.signed_payload)
            signature = base64.b64decode(record.signature_base64, validate=True)
            public_key = self._signer.public_key_for(record.key_id)
        except (TypeError, ValueError):
            return False
        return (
            public_key is not None
            and hashlib.sha256(canonical).hexdigest() == record.payload_hash.removeprefix("sha256:")
            and LocalDevSigner.verify(canonical, signature, public_key)
            and record.signed_payload.get("request_id") == record.request_id
        )

    def _get_and_expire(self, request_id: str, now: datetime) -> OverrideRequest:
        _require_aware_now(now)
        request = self._requests.get(request_id)
        if request is None:
            raise KeyError("override request does not exist")
        if request.status in {"pending", "approved"} and request.expires_at <= now:
            return self._expire(request, now)
        return request

    def _expire(self, request: OverrideRequest, now: datetime) -> OverrideRequest:
        self._ledger.append(
            "override_expired",
            {
                "request_id": request.request_id,
                "control_id": request.control_id,
                "finding_id": request.finding_id,
                "requested_by": request.requested_by,
                "expires_at": request.expires_at.isoformat(),
                "signed_exception_ledger_hash": (
                    request.signed_exception.ledger_entry_hash
                    if request.signed_exception is not None
                    else None
                ),
            },
            now.isoformat(),
            actor="system:exception-expiry",
            reasoning="Override expiry reached; policy waiver is no longer active.",
        )
        return self._requests.set_expired(request.request_id)


def _request_data(request: OverrideRequest, policy_version: str) -> JsonObject:
    return validate_json_object(
        {
            "request_id": request.request_id,
            "control_id": request.control_id,
            "finding_id": request.finding_id,
            "run_id": request.run_id,
            "reason": request.reason,
            "requested_by": request.requested_by,
            "requested_at": request.requested_at.isoformat(),
            "expires_at": request.expires_at.isoformat(),
            "policy_version": policy_version,
        }
    )


def _require_human_session(principal: VerifiedPrincipal, now: datetime) -> None:
    _require_aware_now(now)
    if principal.principal_type != "human":
        raise AuthorizationError("only a verified human principal may request or approve overrides")
    if principal.issuer is None or principal.subject is None:
        raise AuthorizationError("verified issuer and subject are required")
    if principal.principal_id != f"{principal.issuer}#{principal.subject}":
        raise AuthorizationError("principal ID does not match verified issuer and subject")
    if principal.auth_time is None or principal.token_expires_at is None:
        raise AuthorizationError("a live authenticated session is required")
    if principal.auth_time > now or principal.token_expires_at <= now:
        raise AuthorizationError("authenticated session is expired or invalid")


def _require_aware_now(now: datetime) -> None:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("operation timestamp must include a timezone")
