"""Override lifecycle, break-glass, and GitHub App webhook tests. @req REQ-011 @req REQ-017"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from app.api.hooks import create_github_webhook_router
from app.connectors.github_app import (
    GitHubAppWebhookVerifier,
    InMemoryWebhookInbox,
    WebhookError,
    WebhookReplayConflict,
)
from app.connectors.github_app_api import (
    GitHubAppInstallationTokenProvider,
    GitHubAppPublisher,
    GitHubAppRestClient,
)
from app.connectors.github_inbox import SQLAlchemyGitHubWebhookInbox
from app.egress.classify import DataClassifier, DetectionSpan
from app.egress.gate import EgressGate, EgressPolicy, InMemoryEgressAuditSink
from app.egress.redact import Redactor
from app.gates.service import GateCheckResult, GateTransitionReport
from app.identity.break_glass import BreakGlassRequestInput, BreakGlassService
from app.identity.exceptions import (
    InMemoryOverrideRequestStore,
    OverridePolicy,
    OverrideRequestInput,
    OverrideRequestStore,
    OverrideService,
)
from app.identity.persistence import SQLAlchemyOverrideRequestStore
from app.identity.principals import Principal, Role, VerifiedPrincipal
from app.identity.resolution import IdentityResolver, github_principal_id
from app.identity.roles import AuthorizationError
from app.ledger.hashchain import JsonlLedger
from app.ledger.signing import LocalDevSigner
from app.orchestrator.contracts import Event
from app.policy.models import ExceptionProjection
from app.release.readiness import (
    ApiCompatibilityReview,
    ReleaseAssessment,
    ReleaseEvidenceReference,
    evaluate_release_readiness,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

_FIXTURES = Path(__file__).parent / "fixtures" / "github_app"
_NOW = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
_WEBHOOK_SECRET = b"recorded-fixture-webhook-secret-32-bytes"
_HASH = "sha256:" + "a" * 64


def _ledger(path: Path) -> JsonlLedger:
    key_path = path.with_suffix(".key.json")
    return JsonlLedger(path, LocalDevSigner(key_path))


def _principal(account_id: int, role: Role | None) -> VerifiedPrincipal:
    issuer = "github:https://github.com"
    return VerifiedPrincipal(
        principal_id=f"{issuer}#{account_id}",
        workspace_id="workspace-1",
        principal_type="human",
        roles=frozenset({role}) if role is not None else frozenset(),
        auth_time=_NOW - timedelta(minutes=1),
        token_expires_at=_NOW + timedelta(hours=1),
        issuer=issuer,
        subject=str(account_id),
    )


def _overrides(
    tmp_path: Path,
    requests: OverrideRequestStore | None = None,
) -> tuple[OverrideService, JsonlLedger]:
    principal_ids = (10, 20, 30)
    identities = IdentityResolver(
        {
            account_id: Principal(
                issuer="github:https://github.com",
                subject=str(account_id),
                principal_type="human",
            )
            for account_id in principal_ids
        }
    )
    ledger = _ledger(tmp_path / "overrides.jsonl")
    service = OverrideService(
        OverridePolicy(
            version="test-policy",
            default_lifetime_seconds=3600,
            maximum_lifetime_seconds=86400,
            approver_roles=("security_engineer",),
        ),
        requests or InMemoryOverrideRequestStore(),
        LocalDevSigner(tmp_path / "override-key.json"),
        ledger,
        identities,
    )
    return service, ledger


def _approved_override(
    service: OverrideService,
    *,
    now: datetime = _NOW,
) -> ExceptionProjection:
    request = service.request(
        OverrideRequestInput(
            control_id="CTRL-CUSTOM-020",
            reason="Documented compatibility exception during remediation.",
        ),
        _principal(10, None),
        now=now,
    )
    service.approve(request.request_id, _principal(20, "security_engineer"), now=now)
    return service.projections(now=now)[0]


class _ReleaseVerifier:
    def is_verified_principal(self, principal_id: str) -> bool:
        return principal_id in {github_principal_id(10), github_principal_id(20)}

    def is_verified_human(self, principal_id: str) -> bool:
        return self.is_verified_principal(principal_id)

    def is_valid_signed_approval(self, approval: object) -> bool:
        del approval
        return False

    def is_valid_signed_exception(self, exception: ExceptionProjection) -> bool:
        return exception.effective and exception.approval_signature is not None


def test_override_author_cannot_approve_and_expiry_stops_waiver(tmp_path: Path) -> None:
    service, ledger = _overrides(tmp_path)
    request = service.request(
        OverrideRequestInput(
            control_id="CTRL-CUSTOM-020",
            reason="Documented compatibility exception during remediation.",
        ),
        _principal(10, None),
        now=_NOW,
    )

    with pytest.raises(AuthorizationError, match="cannot approve"):
        service.approve(request.request_id, _principal(10, "security_engineer"), now=_NOW)

    service.approve(request.request_id, _principal(20, "security_engineer"), now=_NOW)
    assert "signed_exception" in _ledger_event_types(ledger)
    expired_at = _NOW + timedelta(hours=2)
    assert (
        service.policy_exception(
            finding_id=None,
            control_id="CTRL-CUSTOM-020",
            author_id=github_principal_id(10),
            now=expired_at,
        )
        is None
    )
    projection = service.projections(now=expired_at)[0]
    assert projection.status == "expired"
    assert not projection.effective
    assert "override_expired" in _ledger_event_types(ledger)
    expired_report = evaluate_release_readiness(
        ReleaseAssessment(
            release_id="release-expired",
            commit_sha="b" * 40,
            assessed_on=expired_at.date(),
            author_principal_id=github_principal_id(10),
        ),
        _ReleaseVerifier(),
        exceptions=(projection,),
        now=expired_at,
    )
    assert expired_report.exceptions[0].status == "expired"
    assert not expired_report.exceptions[0].effective


def test_signed_exception_is_in_go_no_go_output(tmp_path: Path) -> None:
    service, _ = _overrides(tmp_path)
    exception = _approved_override(service)
    assessment = ReleaseAssessment(
        release_id="release-1",
        commit_sha="a" * 40,
        assessed_on=date(2026, 12, 3),
        author_principal_id=github_principal_id(10),
        api_compatibility=ApiCompatibilityReview(
            review_complete=True,
            breaking_change_count=1,
            evidence_refs=(
                ReleaseEvidenceReference(
                    system="test",
                    locator="api/compatibility",
                    sha256="1" * 64,
                ),
            ),
        ),
    )

    report = evaluate_release_readiness(
        assessment,
        _ReleaseVerifier(),
        exceptions=(exception,),
        now=_NOW + timedelta(minutes=1),
    )
    serialized = report.model_dump(mode="json")

    assert report.verdict == "No-Go"
    assert report.checks[2].disposition == "override"
    assert report.exceptions[0].effective
    assert report.exceptions[0].approval_signature
    assert serialized["exceptions"][0]["request_id"] == exception.request_id


def test_override_store_persists_approval_and_expiry(tmp_path: Path) -> None:
    database_path = str(tmp_path / "overrides.sqlite")
    store = SQLAlchemyOverrideRequestStore.for_sqlite(database_path)
    store.create_schema()
    service, _ = _overrides(tmp_path, requests=store)
    exception = _approved_override(service)
    reopened = SQLAlchemyOverrideRequestStore.for_sqlite(database_path)

    approved = reopened.get(exception.request_id)
    assert approved is not None
    assert approved.status == "approved"
    assert approved.signed_exception is not None

    expired = service.projections(now=_NOW + timedelta(hours=2))[0]
    expired_after_reopen = reopened.get(exception.request_id)
    assert expired.status == "expired"
    assert expired_after_reopen is not None
    assert expired_after_reopen.status == "expired"
    assert expired_after_reopen.signed_exception is not None


def test_break_glass_is_recorded_offline_and_reconciled_once(tmp_path: Path) -> None:
    local = _ledger(tmp_path / "offline.jsonl")
    central = _ledger(tmp_path / "central.jsonl")
    failure_hash = local.append(
        "break_glass_required",
        {
            "run_id": "release-1",
            "control_id": "CTRL-CUSTOM-021",
            "reason_code": "connection_timeout",
        },
        _NOW.isoformat(),
        actor="gate-service",
        reasoning="Fail-closed outage requires break-glass.",
    )
    del failure_hash
    identities = IdentityResolver(
        {
            account_id: Principal(
                issuer="github:https://github.com",
                subject=str(account_id),
                principal_type="human",
            )
            for account_id in (10, 20)
        }
    )
    policy = OverridePolicy(
        version="test-policy",
        default_lifetime_seconds=3600,
        maximum_lifetime_seconds=86400,
        approver_roles=("security_engineer",),
    )
    service = BreakGlassService(local, central, identities, policy)
    request = service.request(
        BreakGlassRequestInput(
            run_id="release-1",
            control_id="CTRL-CUSTOM-021",
            reason="Emergency review path while the control service is unavailable.",
        ),
        _principal(20, "security_engineer"),
        github_principal_id(10),
        now=_NOW,
    )

    first = service.reconcile(now=_NOW + timedelta(minutes=5))
    second = service.reconcile(now=_NOW + timedelta(minutes=6))

    assert first[0].request_id == request.request_id
    assert first[0].status == "reconciled_pending_review"
    assert second == first
    assert _ledger_event_types(central).count("break_glass_reconciled") == 1
    assert central.verify() == 1


def _ledger_event_types(ledger: JsonlLedger) -> list[str]:
    return [
        json.loads(entry.canonical_record)["payload"]["event_type"]
        for entry in ledger.read_verified_entries()
    ]


def _fixture(name: str) -> dict[str, object]:
    loaded: object = json.loads((_FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _signed_body(payload: dict[str, object]) -> tuple[bytes, str]:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    signature = "sha256=" + hmac.new(_WEBHOOK_SECRET, body, hashlib.sha256).hexdigest()
    return body, signature


def _decode_jwt_segment(value: str) -> dict[str, object]:
    padded = value + "=" * (-len(value) % 4)
    decoded: object = json.loads(base64.urlsafe_b64decode(padded))
    assert isinstance(decoded, dict)
    return decoded


class _Dispatcher:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def submit(self, event: Event) -> object:
        self.events.append(event)
        return {"queued": True}


class _FailOnceDispatcher:
    def __init__(self) -> None:
        self.calls = 0

    def submit(self, event: Event) -> object:
        del event
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError("temporary queue outage")
        return {"queued": True}


@pytest.mark.parametrize(
    ("name", "event_name", "expected_type"),
    [
        ("push", "push", "commit"),
        ("pull_request", "pull_request", "pull_request"),
        ("tag", "create", "tag"),
        ("workflow_run", "workflow_run", "pipeline_run"),
    ],
)
def test_recorded_github_events_are_verified_routed_and_idempotent(
    name: str,
    event_name: str,
    expected_type: str,
) -> None:
    dispatcher = _Dispatcher()
    inbox = InMemoryWebhookInbox()
    verifier = GitHubAppWebhookVerifier(_WEBHOOK_SECRET)
    app = FastAPI()
    app.include_router(create_github_webhook_router(verifier, inbox, dispatcher))
    client = TestClient(app)
    payload = _fixture(name)
    body, signature = _signed_body(payload)
    headers = {
        "X-GitHub-Delivery": f"delivery-{name}",
        "X-GitHub-Event": event_name,
        "X-Hub-Signature-256": signature,
    }

    accepted = client.post("/webhooks/github", content=body, headers=headers)
    replay = client.post("/webhooks/github", content=body, headers=headers)

    assert accepted.status_code == 202
    assert replay.status_code == 202
    assert replay.json()["duplicate"]
    assert len(dispatcher.events) == 1
    assert dispatcher.events[0].event_type == expected_type
    if expected_type == "pull_request":
        assert dispatcher.events[0].pull_request_number == 42
    if expected_type == "pipeline_run":
        assert dispatcher.events[0].pipeline_run_id == 555
    if expected_type == "tag":
        assert dispatcher.events[0].commit_sha is None


def test_forged_signature_and_reused_delivery_id_with_changed_body_are_rejected() -> None:
    dispatcher = _Dispatcher()
    app = FastAPI()
    app.include_router(
        create_github_webhook_router(
            GitHubAppWebhookVerifier(_WEBHOOK_SECRET),
            InMemoryWebhookInbox(),
            dispatcher,
        )
    )
    client = TestClient(app)
    payload = _fixture("push")
    body, signature = _signed_body(payload)
    headers = {
        "X-GitHub-Delivery": "delivery-replay",
        "X-GitHub-Event": "push",
        "X-Hub-Signature-256": signature,
    }

    forged = dict(headers)
    forged["X-Hub-Signature-256"] = "sha256=" + "0" * 64
    assert client.post("/webhooks/github", content=body, headers=forged).status_code == 401
    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 202
    changed_payload = dict(payload)
    changed_payload["after"] = "6666666666666666666666666666666666666666"
    changed_body, changed_signature = _signed_body(changed_payload)
    replay = client.post(
        "/webhooks/github",
        content=changed_body,
        headers={**headers, "X-Hub-Signature-256": changed_signature},
    )

    assert replay.status_code == 409
    assert len(dispatcher.events) == 1


def test_oversized_github_webhook_is_rejected_before_dispatch() -> None:
    dispatcher = _Dispatcher()
    verifier = GitHubAppWebhookVerifier(_WEBHOOK_SECRET, max_payload_bytes=32)
    app = FastAPI()
    app.include_router(create_github_webhook_router(verifier, InMemoryWebhookInbox(), dispatcher))
    response = TestClient(app).post(
        "/webhooks/github",
        content=b"x" * 33,
        headers={
            "X-GitHub-Delivery": "large-delivery",
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": "sha256=" + "0" * 64,
        },
    )

    assert response.status_code == 413
    assert dispatcher.events == []


def test_webhook_delivery_retry_after_dispatch_failure() -> None:
    dispatcher = _FailOnceDispatcher()
    app = FastAPI()
    app.include_router(
        create_github_webhook_router(
            GitHubAppWebhookVerifier(_WEBHOOK_SECRET),
            InMemoryWebhookInbox(),
            dispatcher,
        )
    )
    client = TestClient(app)
    body, signature = _signed_body(_fixture("push"))
    headers = {
        "X-GitHub-Delivery": "delivery-retry",
        "X-GitHub-Event": "push",
        "X-Hub-Signature-256": signature,
    }

    assert client.post("/webhooks/github", content=body, headers=headers).status_code == 503
    retry = client.post("/webhooks/github", content=body, headers=headers)

    assert retry.status_code == 202
    assert retry.json()["queued"]
    assert dispatcher.calls == 2


def test_sql_webhook_inbox_persists_idempotency_state(tmp_path: Path) -> None:
    database_path = str(tmp_path / "webhooks.sqlite")
    inbox = SQLAlchemyGitHubWebhookInbox.for_sqlite(database_path)
    inbox.create_schema()
    event = Event(
        request_id="github:persistent-delivery",
        event_type="commit",
        repository="acme/service",
        branch="main",
        commit_sha="c" * 40,
    )
    delivery, created = inbox.receive("persistent-delivery", "a" * 64, event)
    reopened = SQLAlchemyGitHubWebhookInbox.for_sqlite(database_path)
    duplicate, created_again = reopened.receive("persistent-delivery", "a" * 64, event)

    assert created and not created_again
    assert delivery.state == "pending"
    assert duplicate.event == event
    assert reopened.claim("persistent-delivery")
    assert not inbox.claim("persistent-delivery")
    reopened.release("persistent-delivery")
    assert inbox.claim("persistent-delivery")
    inbox.complete("persistent-delivery")
    completed, _ = reopened.receive("persistent-delivery", "a" * 64, event)
    assert completed.state == "completed"
    with pytest.raises(WebhookReplayConflict):
        reopened.receive("persistent-delivery", "b" * 64, event)


class _NoMatches:
    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


class _TokenProvider:
    def installation_token(self, repository: str) -> str:
        assert repository == "acme/service"
        return "short-lived-installation-token"


class _GitHubTransport:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, bytes]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> tuple[int, bytes]:
        del headers, timeout_seconds
        self.requests.append((method, url, body))
        identifier = 123 if url.endswith("/check-runs") else 456
        return 201, json.dumps({"id": identifier}).encode("utf-8")


class _InstallationResolver:
    def installation_id(self, repository: str) -> int:
        assert repository == "acme/service"
        return 987


class _InstallationTransport:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Mapping[str, str], bytes]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> tuple[int, bytes]:
        assert timeout_seconds == 10.0
        self.requests.append((method, url, headers, body))
        expires_at = (_NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        return 201, json.dumps(
            {"token": "temporary-installation-token", "expires_at": expires_at}
        ).encode()


def test_github_app_token_provider_mints_and_caches_short_lived_installation_tokens() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    transport = _InstallationTransport()
    provider = GitHubAppInstallationTokenProvider(
        1234,
        private_key_pem,
        _InstallationResolver(),
        transport=transport,
        now_provider=lambda: _NOW,
    )

    assert provider.installation_token("acme/service") == "temporary-installation-token"
    assert provider.installation_token("acme/service") == "temporary-installation-token"

    assert len(transport.requests) == 1
    method, url, headers, request_body = transport.requests[0]
    assert method == "POST"
    assert url.endswith("/app/installations/987/access_tokens")
    assert "private" not in request_body.decode("utf-8")
    assert json.loads(request_body)["permissions"]["checks"] == "write"
    jwt = headers["Authorization"].removeprefix("Bearer ")
    encoded_header, encoded_claims, encoded_signature = jwt.split(".")
    assert _decode_jwt_segment(encoded_header) == {"alg": "RS256", "typ": "JWT"}
    claims = _decode_jwt_segment(encoded_claims)
    assert claims["iss"] == 1234
    assert claims["iat"] == int(_NOW.timestamp()) - 60
    expires_at = claims["exp"]
    assert isinstance(expires_at, int)
    assert expires_at <= int(_NOW.timestamp()) + 600
    private_key.public_key().verify(
        base64.urlsafe_b64decode(encoded_signature + "=" * (-len(encoded_signature) % 4)),
        f"{encoded_header}.{encoded_claims}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def test_check_run_and_pr_comment_use_only_egress_approved_summary() -> None:
    detector = _NoMatches()
    audit = InMemoryEgressAuditSink()
    egress = EgressGate(
        DataClassifier(detector, detector),
        Redactor(b"e" * 32, secret_detector=detector, pii_detector=detector),
        audit,
        EgressPolicy(third_party_zero_retention_terms_configured=True),
    )
    transport = _GitHubTransport()
    client = GitHubAppRestClient(_TokenProvider(), transport=transport)
    publisher = GitHubAppPublisher(
        client,
        egress,
        repository_label="internal",
        zero_retention_terms_verified=True,
    )
    report = GateTransitionReport(
        run_id="run-1",
        mode="server",
        authority="AUTHORITATIVE - CI GATE",
        transition="merge",
        category="security",
        decision="Block",
        controls=(
            GateCheckResult(
                control_id="CTRL-SEC-001",
                title="Secret control",
                action="Block",
                passed=False,
                details=("A finding was detected.",),
                evidence_refs=(_HASH,),
            ),
        ),
    )

    result = publisher.publish(
        report,
        repository="acme/service",
        head_sha="a" * 40,
        pull_number=42,
    )
    check_body = json.loads(transport.requests[0][2])
    comment_body = json.loads(transport.requests[1][2])

    assert result.egress.allowed
    assert result.check_run_id == "123"
    assert result.comment_id == "456"
    assert check_body["conclusion"] == "failure"
    assert "A finding was detected." in comment_body["body"]
    assert "source" not in comment_body["body"].lower()
    assert audit.entries[0].consumer == "pr_comment"
    assert len(audit.entries) == 1

    denied_transport = _GitHubTransport()
    denied_publisher = GitHubAppPublisher(
        GitHubAppRestClient(_TokenProvider(), transport=denied_transport),
        egress,
        repository_label="internal",
        zero_retention_terms_verified=False,
    )
    denied = denied_publisher.publish(
        report,
        repository="acme/service",
        head_sha="a" * 40,
        pull_number=42,
    )

    assert not denied.egress.allowed
    assert denied.check_run_id is None
    assert denied.comment_id is None
    assert denied_transport.requests == []
    assert audit.entries[-1].action == "block"


def test_webhook_verifier_rejects_malformed_signature_and_payload_size() -> None:
    verifier = GitHubAppWebhookVerifier(_WEBHOOK_SECRET, max_payload_bytes=10)
    with pytest.raises(WebhookError, match="signature"):
        verifier.verify(
            delivery_id="delivery",
            event_name="push",
            signature="invalid",
            body=b"{}",
        )
    with pytest.raises(WebhookError, match="size limit"):
        verifier.verify(
            delivery_id="delivery",
            event_name="push",
            signature="sha256=" + "0" * 64,
            body=b"{}" * 10,
        )
