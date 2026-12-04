"""Security hardening tests for mTLS proxy attestation and token freshness. @req REQ-014"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.api.v1.auth import (
    AuthenticatedSession,
    StaticMTLSClientVerifier,
    StaticTokenVerifier,
    create_v1_authenticator,
)
from app.api.v1.errors import register_problem_handlers
from app.identity.principals import VerifiedPrincipal
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient


def test_mtls_headers_rejected_in_server_mode_without_proxy_attestation() -> None:
    """Reject spoofed X-Client-Cert-* headers when server mode lacks proxy attestation."""
    principal = VerifiedPrincipal(
        principal_id="mtls:sdlc-ca#ci-runner-01",
        workspace_id="workspace-default",
        principal_type="service_account",
        issuer="mtls:sdlc-ca",
        subject="ci-runner-01",
    )
    verifier = StaticMTLSClientVerifier({("mtls:sdlc-ca", "ci-runner-01"): principal})
    auth = create_v1_authenticator(mtls_verifier=verifier, allow_dev_defaults=False)
    app = FastAPI()
    register_problem_handlers(app)

    @app.get("/me")
    def _me(session: AuthenticatedSession = Depends(auth)) -> dict[str, str]:  # noqa: B008
        return {"principal_id": session.principal.principal_id}

    client = TestClient(app)

    spoofed = client.get(
        "/me",
        headers={
            "X-Client-Cert-Verified": "true",
            "X-Client-Cert-Issuer": "mtls:sdlc-ca",
            "X-Client-Cert-Subject": "ci-runner-01",
        },
    )
    assert spoofed.status_code == 401
    assert spoofed.json()["code"] == "AUTH_MTLS_UNTRUSTED_PROXY"


def test_mtls_headers_accepted_with_valid_proxy_attestation() -> None:
    """Accept mTLS headers only when X-Proxy-Attestation matches trusted_proxy_secret."""
    principal = VerifiedPrincipal(
        principal_id="mtls:sdlc-ca#ci-runner-01",
        workspace_id="workspace-default",
        principal_type="service_account",
        issuer="mtls:sdlc-ca",
        subject="ci-runner-01",
    )
    auth = create_v1_authenticator(
        mtls_verifier=StaticMTLSClientVerifier({("mtls:sdlc-ca", "ci-runner-01"): principal}),
        allow_dev_defaults=False,
        trusted_proxy_secret="proxy-attestation-secret-value",
    )
    app = FastAPI()
    register_problem_handlers(app)

    @app.get("/me")
    def _me(session: AuthenticatedSession = Depends(auth)) -> dict[str, str]:  # noqa: B008
        return {"principal_id": session.principal.principal_id}

    client = TestClient(app)

    bad_secret = client.get(
        "/me",
        headers={
            "X-Client-Cert-Verified": "true",
            "X-Client-Cert-Issuer": "mtls:sdlc-ca",
            "X-Client-Cert-Subject": "ci-runner-01",
            "X-Proxy-Attestation": "wrong-secret",
        },
    )
    assert bad_secret.status_code == 401
    assert bad_secret.json()["code"] == "AUTH_MTLS_UNTRUSTED_PROXY"

    ok = client.get(
        "/me",
        headers={
            "X-Client-Cert-Verified": "true",
            "X-Client-Cert-Issuer": "mtls:sdlc-ca",
            "X-Client-Cert-Subject": "ci-runner-01",
            "X-Proxy-Attestation": "proxy-attestation-secret-value",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["principal_id"] == "mtls:sdlc-ca#ci-runner-01"


def test_expired_bearer_token_rejected_at_v1_auth() -> None:
    """Reject tokens whose token_expires_at is in the past."""
    now = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
    expired_principal = VerifiedPrincipal(
        principal_id="oidc:corp#user-001",
        workspace_id="workspace-default",
        principal_type="human",
        issuer="oidc:corp",
        subject="user-001",
        auth_time=now - timedelta(hours=2),
        token_expires_at=now - timedelta(minutes=1),
    )
    auth = create_v1_authenticator(
        token_verifier=StaticTokenVerifier({"expired-tok": expired_principal}),
        allow_dev_defaults=False,
        now_provider=lambda: now,
    )
    app = FastAPI()
    register_problem_handlers(app)

    @app.get("/me")
    def _me(session: AuthenticatedSession = Depends(auth)) -> dict[str, str]:  # noqa: B008
        return {"principal_id": session.principal.principal_id}

    client = TestClient(app)
    resp = client.get("/me", headers={"Authorization": "Bearer expired-tok"})
    assert resp.status_code == 401
    assert resp.json()["code"] == "AUTH_TOKEN_EXPIRED"
