"""Vendor-neutral notification contracts and channel adapters. @req REQ-015"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal, Protocol
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

NotificationChannelName = Literal[
    "github_pr_comment",
    "email",
    "slack_webhook",
    "teams_webhook",
    "vscode",
]
_EMAIL_PRINCIPAL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class NotificationEvent(BaseModel):
    """Sanitized gate or approval event; source snippets and secret values are excluded."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    event_id: str = Field(min_length=1, max_length=200)
    run_id: str = Field(min_length=1, max_length=200)
    control_ids: tuple[str, ...] = Field(min_length=1)
    authority: Literal[
        "ADVISORY - NOT THE GATE",
        "AUTHORITATIVE - CI GATE",
        "AUTHORITATIVE - SERVER GATE",
    ]
    summary: str = Field(min_length=1, max_length=4000)
    evidence_link: str | None = Field(default=None, max_length=2000)


class NotificationRecipient(BaseModel):
    """Delivery address plus the verified principal it is associated with."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    principal_id: str = Field(min_length=1, max_length=500)
    channel: NotificationChannelName
    destination: str = Field(min_length=1, max_length=2000)

    @field_validator("principal_id")
    @classmethod
    def reject_email_as_identity(cls, value: str) -> str:
        """Keep authorization identifiers separate from email delivery addresses."""
        if _EMAIL_PRINCIPAL.fullmatch(value):
            raise ValueError("principal_id must not be an email address")
        return value

    @classmethod
    def validate_webhook_destination(cls, channel: NotificationChannelName, url: str) -> None:
        """Require HTTPS webhook endpoints; destination URLs are never logged."""
        if channel in {"slack_webhook", "teams_webhook"}:
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("Slack and Teams webhooks must use HTTPS")


class ChannelReceipt(BaseModel):
    """Provider response with only non-sensitive delivery metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider_receipt_id: str | None = Field(default=None, max_length=500)
    provider_status: str = Field(pattern=r"^[A-Za-z0-9._-]{1,100}$")


class NotificationChannel(Protocol):
    """Channel adapter contract used by routing and retry orchestration."""

    @property
    def name(self) -> NotificationChannelName:
        """Return the configured delivery channel."""

    def send(
        self,
        recipient: NotificationRecipient,
        event: NotificationEvent,
        *,
        idempotency_key: str,
    ) -> ChannelReceipt:
        """Send a sanitized event and return provider receipt metadata."""


class TransientDeliveryError(RuntimeError):
    """A channel error that may succeed on a bounded retry."""


class PermanentDeliveryError(RuntimeError):
    """A channel error that will not succeed by retrying."""


class GitHubCommentClient(Protocol):
    """Minimal injected API for posting a comment to a known pull request."""

    def create_comment(
        self,
        repository: str,
        pull_number: int,
        body: str,
        idempotency_key: str,
    ) -> str:
        """Post a comment and return its provider receipt ID."""


class GitHubPRCommentChannel:
    """GitHub PR comment adapter; implementation receives a vendor-neutral event."""

    name: NotificationChannelName = "github_pr_comment"

    def __init__(self, client: GitHubCommentClient, *, repository: str, pull_number: int) -> None:
        if not repository.strip() or pull_number < 1:
            raise ValueError("repository and positive pull number are required")
        self._client = client
        self._repository = repository
        self._pull_number = pull_number

    def send(
        self,
        recipient: NotificationRecipient,
        event: NotificationEvent,
        *,
        idempotency_key: str,
    ) -> ChannelReceipt:
        self._validate_recipient(recipient)
        receipt_id = self._client.create_comment(
            self._repository,
            self._pull_number,
            _render_event(event),
            idempotency_key,
        )
        return ChannelReceipt(provider_receipt_id=receipt_id, provider_status="delivered")

    def _validate_recipient(self, recipient: NotificationRecipient) -> None:
        if recipient.channel != self.name:
            raise PermanentDeliveryError("recipient channel does not match GitHub adapter")


class MessageTransport(Protocol):
    """Injected transport shared by email, webhook, and editor delivery adapters."""

    def send(
        self,
        channel: NotificationChannelName,
        destination: str,
        payload: Mapping[str, object],
        idempotency_key: str,
    ) -> ChannelReceipt:
        """Send a structured message without logging its destination or body."""


class TransportNotificationChannel:
    """Generic typed adapter for email, Slack, Teams, and VS Code transports."""

    def __init__(self, name: NotificationChannelName, transport: MessageTransport) -> None:
        self.name = name
        self._transport = transport

    def send(
        self,
        recipient: NotificationRecipient,
        event: NotificationEvent,
        *,
        idempotency_key: str,
    ) -> ChannelReceipt:
        if recipient.channel != self.name:
            raise PermanentDeliveryError("recipient channel does not match configured adapter")
        NotificationRecipient.validate_webhook_destination(self.name, recipient.destination)
        return self._transport.send(
            self.name,
            recipient.destination,
            _event_payload(event),
            idempotency_key,
        )


def _event_payload(event: NotificationEvent) -> dict[str, object]:
    return {
        "event_id": event.event_id,
        "run_id": event.run_id,
        "control_ids": list(event.control_ids),
        "authority": event.authority,
        "summary": event.summary,
        "evidence_link": event.evidence_link,
    }


def _render_event(event: NotificationEvent) -> str:
    controls = ", ".join(event.control_ids)
    evidence = f"\nEvidence: {event.evidence_link}" if event.evidence_link else ""
    return (
        f"{event.authority}: {event.summary}\n"
        f"Run: {event.run_id}\nUnmet controls: {controls}{evidence}"
    )
