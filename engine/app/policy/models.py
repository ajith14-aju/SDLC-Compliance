"""Validated policy context and exception records. @req REQ-006"""

from datetime import UTC, date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ExceptionRecord(BaseModel):
    """Time-bounded exception request and its human approver."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    reason: str = Field(min_length=1)
    expiry: date
    requested_by: str = Field(min_length=1)
    approver_id: str = Field(min_length=1)
    expires_at: datetime | None = None
    request_id: str | None = None
    finding_id: str | None = None
    control_id: str | None = None
    approval_signature: str | None = None
    ledger_entry_hash: str | None = None

    @field_validator("requested_by", "approver_id")
    @classmethod
    def principal_ids_are_not_emails(cls, value: str) -> str:
        """Reject email addresses where verified principal subjects are required."""
        if "@" in value:
            raise ValueError("identity fields must be verified principal IDs, not email addresses")
        return value

    @field_validator("expires_at")
    @classmethod
    def expiry_is_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("exception expiry must include a timezone")
        return value


class PolicyContext(BaseModel):
    """Trusted run context supplied to deterministic policy evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    evaluation_date: date = Field(default_factory=lambda: datetime.now(UTC).date())
    evaluation_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    author_id: str | None = None
    exception: ExceptionRecord | None = None

    @field_validator("evaluation_time")
    @classmethod
    def evaluation_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("policy evaluation time must include a timezone")
        return value

    @field_validator("author_id")
    @classmethod
    def author_id_is_not_email(cls, value: str | None) -> str | None:
        """Reject an email address as an author identity key."""
        if value is not None and "@" in value:
            raise ValueError("author_id must be a verified principal ID, not an email address")
        return value


ExceptionStatus = Literal["pending", "approved", "rejected", "expired"]


class ExceptionProjection(BaseModel):
    """Signed exception status projected into release and gate reports."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    request_id: str
    control_id: str | None = None
    finding_id: str | None = None
    requested_by: str
    approver_id: str | None = None
    reason: str
    expires_at: datetime
    status: ExceptionStatus
    evidence_ref: str
    approval_signature: str | None = None
    effective: bool = False
    issues: tuple[str, ...] = ()

    @field_validator("expires_at")
    @classmethod
    def projection_expiry_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("exception projection expiry must include a timezone")
        return value
