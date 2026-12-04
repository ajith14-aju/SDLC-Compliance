"""Signed, expiring, separation-of-duties approvals recorded in the ledger. @req REQ-011"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime
from typing import Protocol

import rfc8785
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.identity.principals import PrincipalType, Role, VerifiedPrincipal
from app.identity.resolution import IdentityResolver
from app.identity.roles import AuthorizationError, require_permission, require_role
from app.json_types import JsonObject, JsonValue, validate_json_object
from app.ledger.hashchain import LedgerSink
from app.ledger.signing import LocalDevSigner, Signer


class ApprovalRequest(BaseModel):
    """Trusted request loaded from the engine's approval store, not client-supplied."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    request_id: str = Field(min_length=1, max_length=200)
    requested_payload: dict[str, JsonValue]
    author_principal_ids: tuple[str, ...] = Field(min_length=1)
    author_resolution_complete: bool
    required_roles: tuple[Role, ...] = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=4000)
    scope: str = Field(min_length=1, max_length=1000)
    expires_at: datetime
    control_ids: tuple[str, ...] = ()
    run_id: str = Field(min_length=1, max_length=200)
    policy_version: str = Field(min_length=1, max_length=200)
    evidence_refs: tuple[str, ...] = ()

    @field_validator("author_principal_ids")
    @classmethod
    def reject_email_authors(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any("@" in value or "#" not in value for value in values):
            raise ValueError("author identities must be issuer/subject principal IDs")
        return values

    @model_validator(mode="after")
    def validate_request(self) -> ApprovalRequest:
        if not self.author_resolution_complete:
            return self
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("approval expiry must include a timezone")
        if not self.author_principal_ids or any(
            not item.strip() for item in self.author_principal_ids
        ):
            raise ValueError("resolved author principal IDs must not be empty")
        if any(not item.startswith("CTRL-") for item in self.control_ids):
            raise ValueError("control IDs must use the control catalog namespace")
        if any(not item.startswith("sha256:") for item in self.evidence_refs):
            raise ValueError("approval evidence references must be content hashes")
        return self


class SignedApprovalRecord(BaseModel):
    """Canonical approval contents, payload digest, engine signature and ledger link."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    request_id: str
    approver_principal_id: str
    approver_role: Role
    approver_role_snapshot: tuple[Role, ...]
    principal_type: PrincipalType
    authenticated_at: datetime
    auth_session_ref: str | None
    payload_hash: str
    expires_at: datetime
    signed_payload: dict[str, JsonValue]
    key_id: str
    signature_base64: str
    ledger_entry_hash: str

    @model_validator(mode="after")
    def validate_signed_fields(self) -> SignedApprovalRecord:
        if self.signed_payload.get("request_id") != self.request_id:
            raise ValueError("approval request ID does not match signed contents")
        if self.signed_payload.get("approver_principal_id") != self.approver_principal_id:
            raise ValueError("approver identity does not match signed contents")
        if self.signed_payload.get("approver_role") != self.approver_role:
            raise ValueError("approver role does not match signed contents")
        if self.signed_payload.get("principal_type") != self.principal_type:
            raise ValueError("principal type does not match signed contents")
        if self.signed_payload.get("payload_hash") != self.payload_hash:
            raise ValueError("payload digest does not match signed contents")
        if self.signed_payload.get("engine_key_id") != self.key_id:
            raise ValueError("engine key ID does not match signed contents")
        if self.signed_payload.get("expires_at") != self.expires_at.isoformat():
            raise ValueError("approval expiry does not match signed contents")
        return self


class ApprovalRequestStore(Protocol):
    """Trusted lookup for requests whose authors and payload are already validated."""

    def get(self, request_id: str) -> ApprovalRequest | None:
        """Return a server-owned approval request by ID."""


class ApprovalService:
    """Authorize and sign one human decision, then append it to the immutable ledger."""

    def __init__(
        self,
        signer: Signer,
        ledger: LedgerSink,
        identities: IdentityResolver,
    ) -> None:
        self._signer = signer
        self._ledger = ledger
        self._identities = identities

    def approve(
        self,
        request: ApprovalRequest,
        approver: VerifiedPrincipal,
        *,
        now: datetime,
    ) -> SignedApprovalRecord:
        """Reject unresolved, self/alias, bot, unauthorized, or expired approvals."""
        _require_aware_times(now)
        if not request.author_resolution_complete:
            raise AuthorizationError("unresolved author identity fails closed")
        if approver.issuer is None or approver.subject is None:
            raise AuthorizationError("approver issuer and subject must be verified")
        if approver.principal_id != f"{approver.issuer}#{approver.subject}":
            raise AuthorizationError(
                "approver principal does not match verified issuer and subject"
            )
        if approver.auth_time is None or approver.token_expires_at is None:
            raise AuthorizationError("authentication time and token expiry are required")
        _require_aware_times(approver.auth_time, approver.token_expires_at)
        if approver.auth_time > now:
            raise AuthorizationError("authentication time is in the future")
        if approver.token_expires_at <= now:
            raise AuthorizationError("approver token has expired")
        if request.expires_at <= now:
            raise AuthorizationError("approval request has expired")
        if request.expires_at.tzinfo is None or request.expires_at.utcoffset() is None:
            raise AuthorizationError("approval expiry must include a timezone")

        require_permission(approver, "approval:write")
        author_ids: set[str] = set()
        for author_id in request.author_principal_ids:
            author_ids.update(self._identities.alias_group(author_id, now=now))
        approver_aliases = self._identities.alias_group(approver.principal_id, now=now)
        if author_ids.intersection(approver_aliases):
            raise AuthorizationError("author or linked account cannot approve its own request")
        approver_role = require_role(approver, request.required_roles)

        payload_bytes = rfc8785.dumps(request.requested_payload)
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        approval_id = str(uuid.uuid4())
        signed_payload = validate_json_object(
            {
                "approval_id": approval_id,
                "request_id": request.request_id,
                "approver_principal_id": approver.principal_id,
                "approver_role": approver_role,
                "approver_role_snapshot": sorted(approver.roles),
                "principal_type": approver.principal_type,
                "authenticated_at": approver.auth_time.isoformat(),
                "auth_session_ref": approver.auth_session_ref,
                "payload_hash": f"sha256:{payload_hash}",
                "expires_at": request.expires_at.isoformat(),
                "reason": request.reason,
                "scope": request.scope,
                "author_principal_ids": list(request.author_principal_ids),
                "control_ids": list(request.control_ids),
                "run_id": request.run_id,
                "policy_version": request.policy_version,
                "evidence_refs": list(request.evidence_refs),
                "issuer_subject_verified": True,
                "engine_key_id": self._signer.key_id,
                "issued_at": now.isoformat(),
            }
        )
        canonical_approval = rfc8785.dumps(signed_payload)
        signature = self._signer.sign(canonical_approval)
        signature_base64 = base64.b64encode(signature).decode("ascii")
        ledger_data: JsonObject = {
            "approval": signed_payload,
            "signature_base64": signature_base64,
        }
        ledger_hash = self._ledger.append(
            "signed_approval",
            ledger_data,
            now.isoformat(),
            actor=approver.principal_id,
            reasoning="Verified independent human approval.",
        )
        return SignedApprovalRecord(
            approval_id=approval_id,
            request_id=request.request_id,
            approver_principal_id=approver.principal_id,
            approver_role=approver_role,
            approver_role_snapshot=tuple(sorted(approver.roles)),
            principal_type=approver.principal_type,
            authenticated_at=approver.auth_time,
            auth_session_ref=approver.auth_session_ref,
            payload_hash=f"sha256:{payload_hash}",
            expires_at=request.expires_at,
            signed_payload=signed_payload,
            key_id=self._signer.key_id,
            signature_base64=signature_base64,
            ledger_entry_hash=ledger_hash,
        )

    def verify(self, record: SignedApprovalRecord) -> bool:
        """Verify the canonical approval signature using its recorded engine key ID."""
        public_key = self._signer.public_key_for(record.key_id)
        if public_key is None:
            return False
        try:
            signature = base64.b64decode(record.signature_base64, validate=True)
            return LocalDevSigner.verify(
                rfc8785.dumps(record.signed_payload),
                signature,
                public_key,
            )
        except (ValueError, TypeError):
            return False


def _require_aware_times(*values: datetime) -> None:
    if any(value.tzinfo is None or value.utcoffset() is None for value in values):
        raise ValueError("approval timestamps must include a timezone")
