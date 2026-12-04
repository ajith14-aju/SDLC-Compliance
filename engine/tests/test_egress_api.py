"""Authenticated egress API boundary tests. @req REQ-023"""

from __future__ import annotations

from app.api.egress import create_egress_router
from app.egress.classify import DataClassifier, DetectionSpan
from app.egress.gate import EgressGate, InMemoryEgressAuditSink
from app.egress.redact import Redactor
from app.identity.principals import VerifiedPrincipal
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

_CANARY = "ApiCanarySecretValue_41827"


class NoMatches:
    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


def test_egress_route_authenticates_and_never_serializes_placeholder_map() -> None:
    authenticated = False
    authentication_calls = 0
    principal = VerifiedPrincipal(
        principal_id="oidc:example:developer",
        workspace_id="workspace-1",
        principal_type="human",
    )

    def authenticate() -> VerifiedPrincipal:
        nonlocal authentication_calls
        authentication_calls += 1
        if not authenticated:
            raise HTTPException(status_code=401, detail="authentication required")
        return principal

    detector = NoMatches()
    audit = InMemoryEgressAuditSink()
    gate = EgressGate(
        DataClassifier(detector, detector),
        Redactor(b"e" * 32, secret_detector=detector, pii_detector=detector),
        audit,
    )
    app = FastAPI()
    app.include_router(create_egress_router(gate, authenticate))
    client = TestClient(app)
    request = {
        "request_id": "api-egress-1",
        "consumer": "engine_local",
        "repository_label": "public",
        "payload": {"source": f'password="{_CANARY}"'},
    }

    blocked = client.post("/egress/prepare", json=request)
    assert blocked.status_code == 401
    assert not audit.entries

    authenticated = True
    denied = client.post("/egress/prepare", json=request)
    assert denied.status_code == 403
    assert not audit.entries

    principal = VerifiedPrincipal(
        principal_id="oidc:example:security-reviewer",
        workspace_id="workspace-1",
        principal_type="human",
        roles=frozenset({"security_engineer"}),
    )
    approved = client.post("/egress/prepare", json=request)

    assert approved.status_code == 200
    assert _CANARY not in approved.text
    assert "placeholders" not in approved.json()
    assert "<REDACTED_SECRET_" in approved.text
    assert authentication_calls == 3
    assert len(audit.entries) == 1
