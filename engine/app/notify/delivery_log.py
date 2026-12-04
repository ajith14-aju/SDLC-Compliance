"""Bounded notification retries with append-only delivery audit receipts. @req REQ-015"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.json_types import JsonObject
from app.ledger.hashchain import LedgerSink
from app.notify.channels import (
    NotificationChannel,
    NotificationEvent,
    NotificationRecipient,
    PermanentDeliveryError,
    TransientDeliveryError,
)


class NotificationAuditLog(Protocol):
    """Append-only sink for every delivery attempt and final receipt."""

    def append(self, event_type: str, data: JsonObject, timestamp: str) -> str:
        """Record one notification event and return its audit entry hash."""


class LedgerNotificationAuditLog:
    """Adapt the signed engine ledger to notification delivery audit events."""

    def __init__(self, ledger: LedgerSink) -> None:
        self._ledger = ledger

    def append(self, event_type: str, data: JsonObject, timestamp: str) -> str:
        """Append notification metadata without bodies, email addresses, or webhook URLs."""
        return self._ledger.append(
            event_type,
            data,
            timestamp,
            actor="notification-service",
            reasoning="Notification delivery audit record.",
        )


class Sleeper(Protocol):
    """Injectable delay used by bounded retry policy."""

    def wait(self, seconds: float) -> None:
        """Wait for a retry delay."""


class SystemSleeper:
    """Production delay adapter."""

    def wait(self, seconds: float) -> None:
        """Sleep for the requested bounded interval."""
        time.sleep(seconds)


class DeliveryResult(BaseModel):
    """Non-sensitive delivery outcome for one routed principal/channel pair."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str
    principal_id: str
    channel: str
    disposition: Literal["delivered", "dead_letter"]
    attempts: int = Field(ge=1)
    receipt_id: str | None = None
    audit_hashes: tuple[str, ...]


class NotificationDeliveryService:
    """Retry transient channel failures and append attempts/receipts before returning."""

    def __init__(
        self,
        channels: Mapping[str, NotificationChannel],
        audit_log: NotificationAuditLog,
        *,
        sleeper: Sleeper | None = None,
        now_provider: Callable[[], datetime] | None = None,
        max_attempts: int = 3,
        initial_backoff_seconds: float = 0.25,
        maximum_backoff_seconds: float = 4.0,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        if initial_backoff_seconds < 0 or maximum_backoff_seconds < initial_backoff_seconds:
            raise ValueError("notification backoff bounds are invalid")
        self._channels = dict(channels)
        self._audit_log = audit_log
        self._sleeper = sleeper or SystemSleeper()
        self._now_provider = now_provider or (lambda: datetime.now(UTC))
        self._max_attempts = max_attempts
        self._initial_backoff_seconds = initial_backoff_seconds
        self._maximum_backoff_seconds = maximum_backoff_seconds

    def deliver(
        self,
        event: NotificationEvent,
        recipients: Sequence[NotificationRecipient],
    ) -> tuple[DeliveryResult, ...]:
        """Deliver an event to all routed targets and preserve each attempt in the ledger."""
        return tuple(self._deliver_one(event, recipient) for recipient in recipients)

    def _deliver_one(
        self,
        event: NotificationEvent,
        recipient: NotificationRecipient,
    ) -> DeliveryResult:
        idempotency_key = _idempotency_key(event, recipient)
        channel = self._channels.get(recipient.channel)
        audit_hashes: list[str] = []
        if channel is None:
            return self._record_terminal(
                event,
                recipient,
                audit_hashes,
                attempt=1,
                disposition="dead_letter",
                error_code="channel_not_configured",
            )

        for attempt in range(1, self._max_attempts + 1):
            audit_hashes.append(self._record_attempt(event, recipient, idempotency_key, attempt))
            try:
                receipt = channel.send(
                    recipient,
                    event,
                    idempotency_key=idempotency_key,
                )
            except TransientDeliveryError:
                if attempt < self._max_attempts:
                    audit_hashes.append(
                        self._record_attempt_result(
                            event,
                            recipient,
                            attempt,
                            "transient_failure",
                            "transient_delivery_error",
                            None,
                        )
                    )
                    delay = min(
                        self._initial_backoff_seconds * (2 ** (attempt - 1)),
                        self._maximum_backoff_seconds,
                    )
                    self._sleeper.wait(delay)
                    continue
                return self._record_terminal(
                    event,
                    recipient,
                    audit_hashes,
                    attempt=attempt,
                    disposition="dead_letter",
                    error_code="transient_retry_exhausted",
                )
            except PermanentDeliveryError:
                return self._record_terminal(
                    event,
                    recipient,
                    audit_hashes,
                    attempt=attempt,
                    disposition="dead_letter",
                    error_code="permanent_delivery_error",
                )
            audit_hashes.append(
                self._record_attempt_result(
                    event,
                    recipient,
                    attempt,
                    "delivered",
                    receipt.provider_status,
                    receipt.provider_receipt_id,
                )
            )
            return DeliveryResult(
                event_id=event.event_id,
                principal_id=recipient.principal_id,
                channel=recipient.channel,
                disposition="delivered",
                attempts=attempt,
                receipt_id=receipt.provider_receipt_id,
                audit_hashes=tuple(audit_hashes),
            )
        raise RuntimeError("notification retry loop exited without a terminal receipt")

    def _record_attempt(
        self,
        event: NotificationEvent,
        recipient: NotificationRecipient,
        idempotency_key: str,
        attempt: int,
    ) -> str:
        return self._audit_log.append(
            "notification_delivery_attempt",
            {
                "event_id": event.event_id,
                "run_id": event.run_id,
                "control_ids": list(event.control_ids),
                "principal_id": recipient.principal_id,
                "channel": recipient.channel,
                "attempt": attempt,
                "idempotency_key": idempotency_key,
            },
            self._now().isoformat(),
        )

    def _record_attempt_result(
        self,
        event: NotificationEvent,
        recipient: NotificationRecipient,
        attempt: int,
        disposition: str,
        provider_status: str,
        receipt_id: str | None,
    ) -> str:
        return self._audit_log.append(
            "notification_delivery_receipt",
            {
                "event_id": event.event_id,
                "principal_id": recipient.principal_id,
                "channel": recipient.channel,
                "attempt": attempt,
                "disposition": disposition,
                "provider_status": provider_status,
                "provider_receipt_id": receipt_id or "",
            },
            self._now().isoformat(),
        )

    def _record_terminal(
        self,
        event: NotificationEvent,
        recipient: NotificationRecipient,
        audit_hashes: list[str],
        *,
        attempt: int,
        disposition: Literal["dead_letter"],
        error_code: str,
    ) -> DeliveryResult:
        audit_hashes.append(
            self._record_attempt_result(
                event,
                recipient,
                attempt,
                disposition,
                error_code,
                None,
            )
        )
        return DeliveryResult(
            event_id=event.event_id,
            principal_id=recipient.principal_id,
            channel=recipient.channel,
            disposition=disposition,
            attempts=attempt,
            audit_hashes=tuple(audit_hashes),
        )

    def _now(self) -> datetime:
        timestamp = self._now_provider()
        if (
            not isinstance(timestamp, datetime)
            or timestamp.tzinfo is None
            or timestamp.utcoffset() is None
        ):
            raise ValueError("notification audit clock must return an aware datetime")
        return timestamp


def _idempotency_key(event: NotificationEvent, recipient: NotificationRecipient) -> str:
    value = (
        f"{event.event_id}\0{recipient.channel}\0{recipient.principal_id}\0{recipient.destination}"
    )
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
