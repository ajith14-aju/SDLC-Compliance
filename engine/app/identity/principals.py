"""Verified human, service-account and bot principal models. @req REQ-014"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_EMAIL_ADDRESS = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

PrincipalType = Literal["human", "service_account", "bot", "unresolved"]
Role = Literal[
    "developer",
    "tech_lead",
    "security_engineer",
    "release_manager",
    "compliance_officer",
    "auditor",
    "platform_admin",
]
Permission = Literal[
    "feedback:write",
    "approval:write",
    "break_glass:invoke",
    "role_binding:manage",
    "egress:prepare",
    "gate:transition",
    "ledger:reconcile",
]


class Principal(BaseModel):
    """Canonical identity derived only from a verified issuer and subject. @req REQ-014"""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    issuer: str = Field(min_length=1, max_length=500)
    subject: str = Field(min_length=1, max_length=500)
    principal_type: PrincipalType

    @field_validator("subject")
    @classmethod
    def reject_email_as_subject(cls, value: str) -> str:
        if _EMAIL_ADDRESS.fullmatch(value):
            raise ValueError("identity subject must not be an email address")
        return value

    @property
    def principal_id(self) -> str:
        """Return the stable authorization key; display names and emails are excluded."""
        return f"{self.issuer}#{self.subject}"


class RoleBinding(BaseModel):
    """Reviewed, scoped role assignment with an independent grantor. @req REQ-014"""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    principal_id: str = Field(min_length=1, max_length=500)
    role: Role
    scope: str = Field(min_length=1, max_length=500)
    expires_at: datetime
    granted_by_principal_id: str = Field(min_length=1, max_length=500)
    grant_reason: str = Field(min_length=1, max_length=2000)
    review_status: Literal["approved", "pending", "revoked"]

    @field_validator("principal_id", "granted_by_principal_id")
    @classmethod
    def reject_email_binding_ids(cls, value: str) -> str:
        if _EMAIL_ADDRESS.fullmatch(value):
            raise ValueError("role binding identities must be principal IDs, not emails")
        return value

    @model_validator(mode="after")
    def validate_binding(self) -> RoleBinding:
        if self.principal_id == self.granted_by_principal_id:
            raise ValueError("role binding cannot be self-granted")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("role binding expiry must include a timezone")
        return self


class VerifiedPrincipal(BaseModel):
    """Verified identity, role snapshot, and session claims from auth. @req REQ-014"""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    principal_id: str = Field(min_length=1, max_length=500)
    workspace_id: str = Field(min_length=1, max_length=200)
    principal_type: PrincipalType = "unresolved"
    roles: frozenset[Role] = frozenset()
    permissions: frozenset[Permission] = frozenset()
    auth_time: datetime | None = None
    token_expires_at: datetime | None = None
    auth_session_ref: str | None = Field(default=None, max_length=500)
    issuer: str | None = Field(default=None, max_length=500)
    subject: str | None = Field(default=None, max_length=500)

    @field_validator("principal_id")
    @classmethod
    def reject_email_as_principal_id(cls, value: str) -> str:
        """Require a stable principal identifier rather than an email address."""
        if _EMAIL_ADDRESS.fullmatch(value):
            raise ValueError("principal_id must not be an email address")
        return value

    @model_validator(mode="after")
    def validate_verified_claims(self) -> VerifiedPrincipal:
        if (self.issuer is None) != (self.subject is None):
            raise ValueError("issuer and subject must be supplied together")
        if self.issuer is not None and self.principal_id != f"{self.issuer}#{self.subject}":
            raise ValueError("principal_id must match the verified issuer and subject")
        if self.subject is not None and _EMAIL_ADDRESS.fullmatch(self.subject):
            raise ValueError("verified subject must not be an email address")
        for claim_time in (self.auth_time, self.token_expires_at):
            if claim_time is not None and (
                claim_time.tzinfo is None or claim_time.utcoffset() is None
            ):
                raise ValueError("authentication timestamps must include a timezone")
        return self
