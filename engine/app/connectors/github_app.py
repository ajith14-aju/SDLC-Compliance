"""GitHub App webhook verification, event mapping, and replay-safe inbox. @req REQ-031"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.orchestrator.contracts import Event, EventType, Severity

_SIGNATURE_PATTERN = re.compile(r"^sha256=[0-9a-f]{64}$")
_SHA_PATTERN = re.compile(r"^[0-9a-fA-F]{40,64}$")
WebhookState = Literal["pending", "processing", "completed"]


class WebhookError(ValueError):
    """Raised when an authenticated GitHub delivery is invalid or conflicts with replay state."""


class WebhookSignatureError(WebhookError):
    """Raised when the webhook HMAC header is absent, malformed, or invalid."""


class WebhookReplayConflict(WebhookError):
    """Raised when one delivery ID is reused for different content."""


class VerifiedWebhook(BaseModel):
    """Bounded raw GitHub delivery after successful HMAC verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    delivery_id: str = Field(min_length=1, max_length=200)
    event_name: str = Field(min_length=1, max_length=100)
    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    payload: dict[str, object]


class GitHubAppWebhookVerifier:
    """Verify GitHub's SHA-256 HMAC before parsing or routing event content."""

    def __init__(self, secret: bytes, *, max_payload_bytes: int = 1_000_000) -> None:
        if len(secret) < 32:
            raise ValueError("GitHub webhook secret must be at least 32 bytes")
        if max_payload_bytes < 1:
            raise ValueError("webhook payload limit must be positive")
        self._secret = secret
        self.max_payload_bytes = max_payload_bytes

    def verify(
        self,
        *,
        delivery_id: str,
        event_name: str,
        signature: str,
        body: bytes,
    ) -> VerifiedWebhook:
        """Reject forged, malformed, oversized, or non-object webhook deliveries."""
        if not delivery_id.strip() or len(delivery_id) > 200:
            raise WebhookError("invalid GitHub delivery ID")
        if not event_name.strip() or len(event_name) > 100:
            raise WebhookError("invalid GitHub event name")
        if len(body) > self.max_payload_bytes:
            raise WebhookError("GitHub webhook payload exceeds the configured size limit")
        if not _SIGNATURE_PATTERN.fullmatch(signature):
            raise WebhookSignatureError("GitHub webhook signature is malformed")
        expected = "sha256=" + hmac.new(self._secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise WebhookSignatureError("GitHub webhook signature is invalid")
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise WebhookError("GitHub webhook body is not valid JSON") from error
        if not isinstance(payload, dict) or any(not isinstance(key, str) for key in payload):
            raise WebhookError("GitHub webhook payload must be a JSON object")
        return VerifiedWebhook(
            delivery_id=delivery_id,
            event_name=event_name,
            payload_sha256=hashlib.sha256(body).hexdigest(),
            payload=payload,
        )


@dataclass(frozen=True, slots=True)
class WebhookDelivery:
    """Minimal replay record; it stores only the normalized event, never raw payload text."""

    delivery_id: str
    payload_sha256: str
    event: Event | None
    state: WebhookState


class WebhookInbox(Protocol):
    """Durable inbox interface that owns delivery-ID replay protection."""

    def receive(
        self,
        delivery_id: str,
        payload_sha256: str,
        event: Event | None,
    ) -> tuple[WebhookDelivery, bool]:
        """Insert or return a prior delivery; bool is true only for a new ID."""

    def claim(self, delivery_id: str) -> bool:
        """Claim a pending delivery for dispatch; completed/in-flight events return false."""

    def complete(self, delivery_id: str) -> None:
        """Mark an accepted delivery complete after dispatch succeeds."""

    def release(self, delivery_id: str) -> None:
        """Return a failed dispatch to pending so a redelivery can retry it."""


class InMemoryWebhookInbox:
    """NOT FOR PRODUCTION: thread-safe inbox implementation for recorded-fixture tests."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._deliveries: dict[str, WebhookDelivery] = {}

    def receive(
        self,
        delivery_id: str,
        payload_sha256: str,
        event: Event | None,
    ) -> tuple[WebhookDelivery, bool]:
        with self._lock:
            prior = self._deliveries.get(delivery_id)
            if prior is not None:
                if prior.payload_sha256 != payload_sha256:
                    raise WebhookReplayConflict(
                        "GitHub delivery ID was replayed with different content"
                    )
                return prior, False
            delivery = WebhookDelivery(delivery_id, payload_sha256, event, "pending")
            self._deliveries[delivery_id] = delivery
            return delivery, True

    def claim(self, delivery_id: str) -> bool:
        with self._lock:
            delivery = self._require(delivery_id)
            if delivery.state != "pending":
                return False
            self._deliveries[delivery_id] = WebhookDelivery(
                delivery.delivery_id,
                delivery.payload_sha256,
                delivery.event,
                "processing",
            )
            return True

    def complete(self, delivery_id: str) -> None:
        with self._lock:
            delivery = self._require(delivery_id)
            self._deliveries[delivery_id] = WebhookDelivery(
                delivery.delivery_id,
                delivery.payload_sha256,
                delivery.event,
                "completed",
            )

    def release(self, delivery_id: str) -> None:
        with self._lock:
            delivery = self._require(delivery_id)
            if delivery.state == "processing":
                self._deliveries[delivery_id] = WebhookDelivery(
                    delivery.delivery_id,
                    delivery.payload_sha256,
                    delivery.event,
                    "pending",
                )

    def _require(self, delivery_id: str) -> WebhookDelivery:
        delivery = self._deliveries.get(delivery_id)
        if delivery is None:
            raise KeyError("GitHub delivery was not received")
        return delivery


class EventDispatcher(Protocol):
    """Orchestrator/queue submission boundary; implementation owns routing and tiering."""

    def submit(self, event: Event) -> object:
        """Submit one normalized event to the configured Step 6 orchestration worker."""


class GitHubEventMapper:
    """Map only trusted routing fields into the orchestrator's validated Event schema."""

    def map(self, delivery_id: str, event_name: str, payload: Mapping[str, object]) -> Event | None:
        """Map push, pull-request, tag/release, and workflow-run event types."""
        request_id = f"github:{delivery_id}"
        repository = _mapping(payload.get("repository"))
        repository_name = _string(repository.get("full_name"))
        default_branch = _string(repository.get("default_branch"))
        if repository_name is None or default_branch is None:
            raise WebhookError("GitHub event has no repository identity or default branch")
        _validate_repository(repository_name)

        if event_name == "push":
            ref = _string(payload.get("ref"))
            after = _string(payload.get("after"))
            deleted = payload.get("deleted")
            if ref is None or after is None or not isinstance(deleted, bool):
                raise WebhookError("push event is missing its ref, after SHA, or deleted flag")
            if deleted:
                return None
            if ref.startswith("refs/tags/"):
                return _event(
                    request_id,
                    "tag",
                    repository_name,
                    ref.removeprefix("refs/tags/"),
                    default_branch,
                    True,
                    "high",
                    after,
                )
            if not ref.startswith("refs/heads/"):
                return None
            return _event(
                request_id,
                "commit",
                repository_name,
                ref.removeprefix("refs/heads/"),
                default_branch,
                False,
                None,
                after,
            )

        if event_name == "create":
            if payload.get("ref_type") != "tag":
                return None
            tag = _string(payload.get("ref"))
            sha = _string(payload.get("after"))
            if tag is None:
                raise WebhookError("tag event is missing its tag name")
            return _event(
                request_id,
                "tag",
                repository_name,
                tag,
                default_branch,
                True,
                "high",
                sha,
            )

        if event_name == "release":
            release = _mapping(payload.get("release"))
            tag = _string(release.get("tag_name"))
            sha = _string(release.get("target_commitish"))
            if sha is not None and not _SHA_PATTERN.fullmatch(sha):
                sha = None
            if tag is None:
                raise WebhookError("release event is missing its tag name")
            return _event(
                request_id,
                "tag",
                repository_name,
                tag,
                default_branch,
                True,
                "high",
                sha,
            )

        if event_name == "pull_request":
            action = _string(payload.get("action"))
            if action not in {"opened", "reopened", "synchronize", "ready_for_review"}:
                return None
            pull = _mapping(payload.get("pull_request"))
            base = _mapping(pull.get("base"))
            head = _mapping(pull.get("head"))
            base_branch = _string(base.get("ref"))
            head_branch = _string(head.get("ref"))
            head_sha = _string(head.get("sha"))
            pull_number = payload.get("number")
            if None in (base_branch, head_branch, head_sha):
                raise WebhookError("pull-request event is missing base, head, or commit identity")
            if isinstance(pull_number, bool) or not isinstance(pull_number, int) or pull_number < 1:
                raise WebhookError("pull-request event has an invalid number")
            return _event(
                request_id,
                "pull_request",
                repository_name,
                _required(head_branch),
                _required(base_branch),
                False,
                None,
                _required(head_sha),
                pull_request_number=pull_number,
            )

        if event_name == "workflow_run":
            workflow_run = _mapping(payload.get("workflow_run"))
            action = _string(payload.get("action"))
            branch = _string(workflow_run.get("head_branch"))
            sha = _string(workflow_run.get("head_sha"))
            pipeline_run_id = workflow_run.get("id")
            if branch is None or sha is None:
                raise WebhookError("workflow-run event is missing branch or head SHA")
            if (
                isinstance(pipeline_run_id, bool)
                or not isinstance(pipeline_run_id, int)
                or pipeline_run_id < 1
            ):
                raise WebhookError("workflow-run event has an invalid run ID")
            severity: Severity | None = (
                "high"
                if action == "completed" and workflow_run.get("conclusion") == "failure"
                else None
            )
            return _event(
                request_id,
                "pipeline_run",
                repository_name,
                branch,
                default_branch,
                False,
                severity,
                sha,
                pipeline_run_id=pipeline_run_id,
            )
        return None


def _event(
    request_id: str,
    event_type: EventType,
    repository: str,
    branch: str,
    target_branch: str | None,
    release_candidate: bool,
    severity_hint: Severity | None,
    sha: str | None,
    *,
    pull_request_number: int | None = None,
    pipeline_run_id: int | None = None,
) -> Event:
    if sha is not None and not _SHA_PATTERN.fullmatch(sha):
        raise WebhookError("GitHub event commit SHA is malformed")
    return Event(
        request_id=request_id,
        event_type=event_type,
        repository=repository,
        branch=branch,
        target_branch=target_branch,
        commit_sha=sha,
        pull_request_number=pull_request_number,
        pipeline_run_id=pipeline_run_id,
        release_candidate=release_candidate,
        severity_hint=severity_hint,
    )


def _mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise WebhookError("GitHub event payload contains an invalid object")
    return value


def _string(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _required(value: str | None) -> str:
    if value is None:
        raise WebhookError("GitHub event field is missing")
    return value


def _validate_repository(value: str) -> None:
    parts = value.split("/")
    if len(parts) != 2 or any(not item or item in {".", ".."} for item in parts):
        raise WebhookError("GitHub repository must be a single owner/name pair")
