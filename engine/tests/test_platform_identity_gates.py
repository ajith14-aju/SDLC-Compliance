"""CI connector, gate, identity, and approval tests.

@req REQ-006
@req REQ-014
@req REQ-031
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from app.api.gate import PreparedGateRun
from app.cicd.governance import verify_required_branch_protection
from app.connectors.azure_devops import AzureDevOpsConnectorStub
from app.connectors.base import ConnectorNotConfigured, IssueRequest
from app.connectors.github import (
    GitHubAPIError,
    GitHubEvidence,
    GitHubPayload,
    GitHubRestClient,
    TransportResponse,
)
from app.connectors.github_app_api import GitHubPublicationResult
from app.connectors.gitlab import GitLabConnectorStub
from app.connectors.jenkins import JenkinsConnectorStub
from app.egress.gate import EgressDecision
from app.gates.service import (
    EngineUnavailable,
    GateCheck,
    GateService,
    GateTransition,
    GateTransitionReport,
)
from app.identity.principals import Principal, PrincipalType, Role, VerifiedPrincipal
from app.identity.resolution import (
    GitHubAccountEvidence,
    IdentityResolver,
    LinkedIdentityRecord,
    github_principal_id,
)
from app.identity.roles import AuthorizationError
from app.identity.signed_approvals import ApprovalRequest, ApprovalService
from app.ledger.hashchain import JsonlLedger
from app.ledger.signing import LocalDevSigner
from app.main import create_app
from app.notify.channels import (
    ChannelReceipt,
    NotificationChannelName,
    NotificationEvent,
    NotificationRecipient,
    TransientDeliveryError,
)
from app.notify.delivery_log import LedgerNotificationAuditLog, NotificationDeliveryService
from app.notify.routing import NotificationRouter
from fastapi.testclient import TestClient

NOW = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
_HASH = "sha256:" + "a" * 64
_OWNER_ID = "github:https://github.com#20"


def _ledger(tmp_path: Path) -> JsonlLedger:
    state = tmp_path / "state"
    return JsonlLedger(state / "ledger.jsonl", LocalDevSigner(state / "local-dev-key.json"))


class _BranchSource:
    def __init__(self, data: dict[str, object] | list[object]) -> None:
        self.payload = GitHubPayload(
            data=data,
            evidence=(
                GitHubEvidence(
                    endpoint="/repos/acme/app/branches/main/protection",
                    content_hash=_HASH,
                ),
            ),
        )

    def get_branch_protection(self, owner: str, repository: str, branch: str) -> GitHubPayload:
        del owner, repository, branch
        return self.payload

    def get_check_runs(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        del owner, repository, ref
        return self.payload

    def get_commit_statuses(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        del owner, repository, ref
        return self.payload

    def get_rulesets(self, owner: str, repository: str) -> GitHubPayload:
        del owner, repository
        return self.payload

    def get_pull_request(self, owner: str, repository: str, pull_number: int) -> GitHubPayload:
        del owner, repository, pull_number
        return self.payload

    def get_reviews(self, owner: str, repository: str, pull_number: int) -> GitHubPayload:
        del owner, repository, pull_number
        return self.payload

    def get_audit_log(self, owner: str, repository: str) -> GitHubPayload:
        del owner, repository
        return self.payload


def test_missing_required_branch_protection_emits_control_findings() -> None:
    source = _BranchSource(
        {
            "required_status_checks": {"contexts": ["unit-tests"], "checks": []},
            "required_pull_request_reviews": {
                "required_approving_review_count": 0,
                "require_code_owner_reviews": False,
            },
        }
    )

    report = verify_required_branch_protection(
        source=source,
        owner="acme",
        repository="app",
        branch="main",
        mode="ci",
    )

    assert report.status == "fail"
    assert {control.control_id for control in report.controls if control.status == "fail"} == {
        "CTRL-CUSTOM-014",
        "CTRL-CUSTOM-017",
    }
    assert all(control.evidence[0].content_hash == _HASH for control in report.controls)
    assert any("SDLC Governance / sdlc-check" in item for item in report.controls[0].details)


def test_branch_protection_api_error_fails_both_controls_closed() -> None:
    class UnavailableSource(_BranchSource):
        def get_branch_protection(
            self,
            owner: str,
            repository: str,
            branch: str,
        ) -> GitHubPayload:
            del owner, repository, branch
            raise GitHubAPIError(
                endpoint="/repos/acme/app/branches/main/protection",
                status_code=404,
                evidence=GitHubEvidence(
                    endpoint="/repos/acme/app/branches/main/protection",
                    content_hash=_HASH,
                ),
                reason="GitHub returned 404",
            )

    report = verify_required_branch_protection(
        source=UnavailableSource({}),
        owner="acme",
        repository="app",
        branch="main",
        mode="ci",
    )

    assert report.status == "fail"
    assert all(control.status == "fail" for control in report.controls)
    assert all(control.evidence[0].content_hash == _HASH for control in report.controls)


def test_required_check_and_human_review_configuration_passes() -> None:
    source = _BranchSource(
        {
            "required_status_checks": {
                "contexts": ["SDLC Governance / sdlc-check"],
                "checks": [],
            },
            "required_pull_request_reviews": {
                "required_approving_review_count": 1,
                "require_code_owner_reviews": True,
            },
        }
    )

    report = verify_required_branch_protection(
        source=source,
        owner="acme",
        repository="app",
        branch="main",
        mode="ci",
    )

    assert report.status == "pass"
    assert all(control.status == "pass" for control in report.controls)


def test_github_oauth_identity_is_read_from_authenticated_user_endpoint() -> None:
    class Transport:
        def __init__(self) -> None:
            self.url = ""

        def get(
            self,
            url: str,
            *,
            headers: Mapping[str, str],
            timeout_seconds: float,
        ) -> TransportResponse:
            del headers, timeout_seconds
            self.url = url
            return TransportResponse(
                status_code=200,
                body=b'{"id":20,"type":"User","login":"example"}',
                headers={},
            )

    transport = Transport()
    payload = GitHubRestClient("test-token", transport=transport).get_authenticated_user()

    assert isinstance(payload.data, dict)
    assert payload.data["id"] == 20
    assert transport.url.endswith("/user")


def test_gitlab_jenkins_and_azure_stubs_share_vendor_neutral_contracts() -> None:
    stubs = (
        GitLabConnectorStub().connectors,
        JenkinsConnectorStub().connectors,
        AzureDevOpsConnectorStub().connectors,
    )
    issue = IssueRequest(title="remediation", body="details")

    for connector in stubs:
        assert connector.source_control.provider_name == connector.provider_name
        with pytest.raises(ConnectorNotConfigured):
            connector.source_control.get_branch_protection("org/repo", "main")
        with pytest.raises(ConnectorNotConfigured):
            connector.ci.get_check_runs("org/repo", "a" * 40)
        with pytest.raises(ConnectorNotConfigured):
            connector.issue_tracker.create_issue("org/repo", issue)
        with pytest.raises(ConnectorNotConfigured):
            connector.scanners[connector.provider_name].scan(Path("."), "base", "head")


class _RequestRecorder:
    def __init__(self) -> None:
        self.requested_events: list[NotificationEvent] = []
        self.calls = 0

    @property
    def name(self) -> NotificationChannelName:
        return "email"

    def send(
        self,
        recipient: NotificationRecipient,
        event: NotificationEvent,
        *,
        idempotency_key: str,
    ) -> ChannelReceipt:
        del recipient, idempotency_key
        self.calls += 1
        self.requested_events.append(event)
        if self.calls == 1:
            raise TransientDeliveryError("temporary provider outage")
        return ChannelReceipt(provider_receipt_id="mail-receipt-1", provider_status="delivered")


class _NoWait:
    def __init__(self) -> None:
        self.delays: list[float] = []

    def wait(self, seconds: float) -> None:
        self.delays.append(seconds)


class _Runner:
    def __init__(self, checks: Sequence[GateCheck] = (), *, unavailable: bool = False) -> None:
        self.checks = tuple(checks)
        self.unavailable = unavailable

    def evaluate(self, run_id: str, transition: GateTransition) -> Sequence[GateCheck]:
        del run_id, transition
        if self.unavailable:
            raise EngineUnavailable("connection_timeout")
        return self.checks


def _gate_service(tmp_path: Path) -> tuple[GateService, JsonlLedger, _RequestRecorder, _NoWait]:
    ledger = _ledger(tmp_path)
    recipient = NotificationRecipient(
        principal_id=_OWNER_ID,
        channel="email",
        destination="owner@example.test",
    )
    router = NotificationRouter(
        control_owners={"CTRL-CUSTOM-014": (recipient,)},
        codeowners=(),
        role_routes={},
    )
    channel = _RequestRecorder()
    sleeper = _NoWait()
    deliveries = NotificationDeliveryService(
        {"email": channel},
        LedgerNotificationAuditLog(ledger),
        sleeper=sleeper,
        now_provider=lambda: NOW,
        initial_backoff_seconds=0.1,
    )
    return (
        GateService(ledger, router, deliveries, now_provider=lambda: NOW),
        ledger,
        channel,
        sleeper,
    )


def test_failed_required_check_blocks_and_notifies_owner_with_control_id(tmp_path: Path) -> None:
    service, ledger, channel, sleeper = _gate_service(tmp_path)
    check = GateCheck(
        control_id="CTRL-CUSTOM-014",
        title="Required unit and integration checks",
        passed=False,
        policy_action="block",
        required_check=True,
        details=("required unit-tests check failed",),
        evidence_refs=(_HASH,),
    )

    report = service.transition(
        run_id="run-block",
        mode="ci",
        transition="merge",
        category="security",
        runner=_Runner((check,)),
        unavailable_control_id="CTRL-CUSTOM-014",
    )

    assert report.decision == "Block"
    assert report.notifications[0].disposition == "delivered"
    assert report.notifications[0].attempts == 2
    assert "CTRL-CUSTOM-014" in channel.requested_events[0].summary
    assert sleeper.delays == [0.1]
    entries = [
        json.loads(line)
        for line in (tmp_path / "state" / "ledger.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    event_types = [entry["payload"]["event_type"] for entry in entries]
    assert event_types.count("notification_delivery_attempt") == 2
    assert event_types.count("notification_delivery_receipt") == 2
    assert ledger.verify() == len(entries)


def test_engine_unavailable_fails_closed_with_break_glass_record(tmp_path: Path) -> None:
    service, ledger, _, _ = _gate_service(tmp_path)

    report = service.transition(
        run_id="run-outage",
        mode="ci",
        transition="promotion",
        category="release",
        runner=_Runner(unavailable=True),
        unavailable_control_id="CTRL-CUSTOM-014",
    )

    assert report.decision == "Block"
    assert report.break_glass == "required"
    assert report.controls[0].evidence_refs
    records = ledger.read_verified_entries()
    event_types = [json.loads(entry.canonical_record)["payload"]["event_type"] for entry in records]
    assert "gate_engine_unavailable" in event_types
    assert "break_glass_required" in event_types


def test_engine_unavailable_low_risk_check_fails_open_with_warning(tmp_path: Path) -> None:
    service, ledger, _, _ = _gate_service(tmp_path)

    report = service.transition(
        run_id="run-advisory",
        mode="ci",
        transition="merge",
        category="low_risk_advisory",
        runner=_Runner(unavailable=True),
        unavailable_control_id="CTRL-CUSTOM-014",
    )

    assert report.decision == "Warn"
    assert report.break_glass == "not_required"
    assert ledger.verify() == 1


def test_gate_api_requires_an_authorized_ci_service_identity(tmp_path: Path) -> None:
    class Runs:
        def resolve(self, run_id: str, transition: GateTransition) -> PreparedGateRun:
            assert run_id == "api-run"
            assert transition == "merge"
            check = GateCheck(
                control_id="CTRL-CUSTOM-014",
                title="Required tests",
                passed=False,
                policy_action="block",
                required_check=True,
                details=("integration check failed",),
                evidence_refs=(_HASH,),
            )
            return PreparedGateRun(
                runner=_Runner((check,)),
                category="security",
                unavailable_control_id="CTRL-CUSTOM-014",
            )

    service, _, _, _ = _gate_service(tmp_path)
    issuer = "github-actions://engine"
    ci_principal = VerifiedPrincipal(
        principal_id=f"{issuer}#workflow-123",
        workspace_id="workspace-1",
        principal_type="service_account",
        permissions=frozenset({"gate:transition"}),
        issuer=issuer,
        subject="workflow-123",
    )
    client = TestClient(
        create_app(
            authenticate=lambda: ci_principal,
            gate_service=service,
            gate_runs=Runs(),
            gate_mode="ci",
        )
    )

    response = client.post(
        "/gate/transitions",
        json={"run_id": "api-run", "transition": "merge"},
    )

    assert response.status_code == 200
    assert response.json()["decision"] == "Block"

    human = VerifiedPrincipal(
        principal_id="github:https://github.com#20",
        workspace_id="workspace-1",
        principal_type="human",
        roles=frozenset({"security_engineer"}),
        issuer="github:https://github.com",
        subject="20",
    )
    denied = TestClient(
        create_app(
            authenticate=lambda: human,
            gate_service=service,
            gate_runs=Runs(),
            gate_mode="ci",
        )
    ).post("/gate/transitions", json={"run_id": "api-run", "transition": "merge"})
    assert denied.status_code == 403


def test_server_gate_api_publishes_required_github_check(tmp_path: Path) -> None:
    class Runs:
        def resolve(self, run_id: str, transition: GateTransition) -> PreparedGateRun:
            assert run_id == "server-run"
            assert transition == "merge"
            check = GateCheck(
                control_id="CTRL-CUSTOM-014",
                title="Required tests",
                passed=False,
                policy_action="block",
                required_check=True,
                details=("integration check failed",),
                evidence_refs=(_HASH,),
            )
            return PreparedGateRun(
                runner=_Runner((check,)),
                category="security",
                unavailable_control_id="CTRL-CUSTOM-014",
                github_repository="acme/service",
                head_sha="a" * 40,
                pull_request_number=42,
            )

    class Publisher:
        def __init__(self) -> None:
            self.reports: list[GateTransitionReport] = []

        def publish(
            self,
            report: GateTransitionReport,
            *,
            repository: str,
            head_sha: str,
            pull_number: int | None,
        ) -> GitHubPublicationResult:
            assert repository == "acme/service"
            assert head_sha == "a" * 40
            assert pull_number == 42
            self.reports.append(report)
            return GitHubPublicationResult(
                egress=EgressDecision(
                    request_id=f"github-publish:{report.run_id}",
                    allowed=True,
                    consumer="pr_comment",
                    classification="internal",
                    output_bytes=128,
                    redaction_count=0,
                    reason_code="allowed",
                ),
                check_run_id="check-123",
                comment_id="comment-456",
            )

    publisher = Publisher()
    service, _, _, _ = _gate_service(tmp_path)
    issuer = "github-actions://engine"
    ci_principal = VerifiedPrincipal(
        principal_id=f"{issuer}#workflow-123",
        workspace_id="workspace-1",
        principal_type="service_account",
        permissions=frozenset({"gate:transition"}),
        issuer=issuer,
        subject="workflow-123",
    )
    client = TestClient(
        create_app(
            authenticate=lambda: ci_principal,
            gate_service=service,
            gate_runs=Runs(),
            gate_mode="server",
            github_result_publisher=publisher,
        )
    )

    response = client.post(
        "/gate/transitions",
        json={"run_id": "server-run", "transition": "merge"},
    )

    assert response.status_code == 200
    assert response.json()["authority"] == "AUTHORITATIVE - SERVER GATE"
    assert len(publisher.reports) == 1
    assert publisher.reports[0].decision == "Block"


def _principal(account_id: int, kind: PrincipalType = "human") -> Principal:
    return Principal(
        issuer="github:https://github.com",
        subject=str(account_id),
        principal_type=kind,
    )


def _identity_resolver() -> IdentityResolver:
    account_ids = (10, 11, 20, 30, 99)
    accounts = {
        account_id: _principal(account_id, "bot" if account_id == 30 else "human")
        for account_id in account_ids
    }
    link = LinkedIdentityRecord(
        principal_ids=(github_principal_id(10), github_principal_id(11)),
        reviewed_by_principal_id=github_principal_id(99),
        evidence_ref=_HASH,
        expires_at=NOW + timedelta(days=30),
        status="approved",
    )
    return IdentityResolver(accounts, (link,))


def _approval_request(
    *,
    author_id: str = github_principal_id(10),
    author_resolved: bool = True,
) -> ApprovalRequest:
    return ApprovalRequest(
        request_id="override-1",
        requested_payload={"control_id": "CTRL-SEC-001", "decision": "accept"},
        author_principal_ids=(author_id,),
        author_resolution_complete=author_resolved,
        required_roles=("security_engineer",),
        reason="A time-limited exception is requested.",
        scope="acme/service:production",
        expires_at=NOW + timedelta(hours=2),
        control_ids=("CTRL-SEC-001",),
        run_id="run-approval",
        policy_version="policy-7",
        evidence_refs=(_HASH,),
    )


def _approver(
    account_id: int,
    *,
    kind: PrincipalType = "human",
    roles: frozenset[Role] = frozenset({"security_engineer"}),
    token_expires_at: datetime = NOW + timedelta(hours=1),
) -> VerifiedPrincipal:
    issuer = "github:https://github.com"
    return VerifiedPrincipal(
        principal_id=f"{issuer}#{account_id}",
        workspace_id="workspace-1",
        principal_type=kind,
        roles=roles,
        auth_time=NOW - timedelta(minutes=2),
        token_expires_at=token_expires_at,
        auth_session_ref="session:test",
        issuer=issuer,
        subject=str(account_id),
    )


def test_approval_is_signed_and_appended_to_ledger(tmp_path: Path) -> None:
    signer = LocalDevSigner(tmp_path / "engine-key.json")
    ledger = _ledger(tmp_path)
    service = ApprovalService(signer, ledger, _identity_resolver())

    approval = service.approve(_approval_request(), _approver(20), now=NOW)

    assert approval.approver_principal_id == github_principal_id(20)
    assert approval.payload_hash.startswith("sha256:")
    assert approval.expires_at == NOW + timedelta(hours=2)
    assert service.verify(approval)
    assert ledger.verify() == 1


def test_approval_api_uses_server_request_and_enforces_rbac(tmp_path: Path) -> None:
    class Requests:
        def get(self, request_id: str) -> ApprovalRequest | None:
            return _approval_request() if request_id == "override-1" else None

    service = ApprovalService(
        LocalDevSigner(tmp_path / "api-key.json"),
        _ledger(tmp_path / "api-ledger"),
        _identity_resolver(),
    )
    authorized = TestClient(
        create_app(
            approval_service=service,
            approval_requests=Requests(),
            authenticate=lambda: _approver(20),
            approval_now_provider=lambda: NOW,
        )
    )
    response = authorized.post("/approvals/override-1/approve")

    assert response.status_code == 200
    assert response.json()["approver_principal_id"] == github_principal_id(20)

    denied = TestClient(
        create_app(
            approval_service=service,
            approval_requests=Requests(),
            authenticate=lambda: _approver(20, roles=frozenset()),
            approval_now_provider=lambda: NOW,
        )
    ).post("/approvals/override-1/approve")
    assert denied.status_code == 403


@pytest.mark.parametrize(
    ("author_id", "approver_id", "resolved", "kind", "expires_at", "reason"),
    [
        (github_principal_id(10), 10, True, "human", NOW + timedelta(hours=1), "self"),
        (github_principal_id(10), 11, True, "human", NOW + timedelta(hours=1), "linked"),
        (github_principal_id(10), 30, True, "bot", NOW + timedelta(hours=1), "bot"),
        (github_principal_id(10), 20, False, "human", NOW + timedelta(hours=1), "unresolved"),
        (github_principal_id(10), 20, True, "human", NOW - timedelta(seconds=1), "expired"),
    ],
)
def test_invalid_approval_identity_or_session_is_denied(
    tmp_path: Path,
    author_id: str,
    approver_id: int,
    resolved: bool,
    kind: PrincipalType,
    expires_at: datetime,
    reason: str,
) -> None:
    del reason
    service = ApprovalService(
        LocalDevSigner(tmp_path / f"{approver_id}-key.json"),
        _ledger(tmp_path / f"ledger-{approver_id}-{kind}"),
        _identity_resolver(),
    )
    with pytest.raises(AuthorizationError):
        service.approve(
            _approval_request(author_id=author_id, author_resolved=resolved),
            _approver(approver_id, kind=kind, token_expires_at=expires_at),
            now=NOW,
        )


def test_pr_and_coauthor_identity_resolution_fails_closed_when_missing() -> None:
    resolver = _identity_resolver()
    unresolved = resolver.resolve_author_set(
        pull_request_author=None,
        commit_authors=(),
        now=NOW,
    )

    assert not unresolved.resolved
    assert set(unresolved.unresolved_sources) == {"commit_author", "pull_request_author"}


def test_unresolved_and_expired_oauth_sessions_do_not_resolve() -> None:
    resolver = _identity_resolver()
    evidence = GitHubAccountEvidence(
        account_id=20,
        account_type="User",
        source="oauth_session",
        verified=True,
    )

    assert (
        resolver.resolve_oauth_session(
            evidence,
            authenticated_at=NOW - timedelta(minutes=5),
            token_expires_at=NOW - timedelta(seconds=1),
            now=NOW,
        )
        is None
    )
    assert resolver.resolve_github_account(evidence.model_copy(update={"verified": False})) is None
