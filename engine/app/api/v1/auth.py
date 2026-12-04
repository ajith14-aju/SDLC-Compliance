"""Token and mTLS authentication for the v1 IDE API. @req REQ-014"""

from __future__ import annotations

import hmac
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, Protocol

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.v1.errors import ProblemException
from app.identity.principals import Permission, PrincipalType, Role, VerifiedPrincipal
from app.identity.roles import ROLE_PERMISSIONS

AuthMethod = Literal["token", "mtls"]

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    description="OIDC or personal access bearer token.",
    auto_error=False,
)


@dataclass(frozen=True, slots=True)
class AuthenticatedSession:
    """Resolved principal together with the verified authentication mechanism."""

    principal: VerifiedPrincipal
    auth_method: AuthMethod


class TokenVerifier(Protocol):
    """Verify a bearer token into a VerifiedPrincipal."""

    def verify_token(self, token: str) -> VerifiedPrincipal | None:
        """Return a VerifiedPrincipal for a valid token, or None."""


class MTLSClientVerifier(Protocol):
    """Verify an mTLS client certificate subject/issuer into a VerifiedPrincipal."""

    def verify_client_cert(
        self,
        *,
        issuer: str,
        subject: str,
        fingerprint: str | None = None,
    ) -> VerifiedPrincipal | None:
        """Return a VerifiedPrincipal for a trusted client certificate, or None."""


class StaticTokenVerifier:
    """In-memory constant-time token registry for local/dev/test deployments."""

    def __init__(self, tokens: Mapping[str, VerifiedPrincipal] | None = None) -> None:
        self._tokens: dict[str, VerifiedPrincipal] = dict(tokens or {})

    def verify_token(self, token: str) -> VerifiedPrincipal | None:
        """Look up a token using constant-time comparison."""
        for expected, principal in self._tokens.items():
            if hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
                return principal
        return None


class StaticMTLSClientVerifier:
    """In-memory mTLS client-certificate subject/issuer verifier."""

    def __init__(
        self,
        identities: Mapping[tuple[str, str], VerifiedPrincipal] | None = None,
    ) -> None:
        self._identities: dict[tuple[str, str], VerifiedPrincipal] = dict(identities or {})

    def verify_client_cert(
        self,
        *,
        issuer: str,
        subject: str,
        fingerprint: str | None = None,
    ) -> VerifiedPrincipal | None:
        """Resolve a verified (issuer, subject) pair from an mTLS peer certificate."""
        del fingerprint
        return self._identities.get((issuer, subject))


def build_default_dev_principals() -> tuple[
    dict[str, VerifiedPrincipal],
    dict[tuple[str, str], VerifiedPrincipal],
]:
    """NOT FOR PRODUCTION: create local/test principals (no email IDs, explicit roles)."""
    dev_principal = VerifiedPrincipal(
        principal_id="oidc:local-dev#dev-001",
        workspace_id="workspace-default",
        principal_type="human",
        roles=frozenset({"developer", "tech_lead", "security_engineer"}),
        permissions=frozenset(
            ROLE_PERMISSIONS["tech_lead"] | ROLE_PERMISSIONS["security_engineer"]
        ),
        issuer="oidc:local-dev",
        subject="dev-001",
    )
    reviewer_principal = VerifiedPrincipal(
        principal_id="oidc:local-dev#sec-002",
        workspace_id="workspace-default",
        principal_type="human",
        roles=frozenset({"security_engineer", "release_manager", "compliance_officer"}),
        permissions=frozenset(
            ROLE_PERMISSIONS["security_engineer"]
            | ROLE_PERMISSIONS["release_manager"]
            | ROLE_PERMISSIONS["compliance_officer"]
        ),
        issuer="oidc:local-dev",
        subject="sec-002",
    )
    ci_principal = VerifiedPrincipal(
        principal_id="mtls:sdlc-ca#ci-runner-01",
        workspace_id="workspace-default",
        principal_type="service_account",
        roles=frozenset(),
        permissions=frozenset({"gate:transition", "egress:prepare"}),
        issuer="mtls:sdlc-ca",
        subject="ci-runner-01",
    )
    tokens: dict[str, VerifiedPrincipal] = {
        "sdlc-dev-token": dev_principal,
        "sdlc-reviewer-token": reviewer_principal,
        "sdlc-ci-token": ci_principal,
    }
    mtls: dict[tuple[str, str], VerifiedPrincipal] = {
        ("mtls:sdlc-ca", "ci-runner-01"): ci_principal,
        ("mtls:sdlc-ca", "dev-workstation-01"): dev_principal,
    }
    return tokens, mtls


def create_v1_authenticator(
    *,
    token_verifier: TokenVerifier | None = None,
    mtls_verifier: MTLSClientVerifier | None = None,
    legacy_authenticate: Callable[[], VerifiedPrincipal] | None = None,
    allow_dev_defaults: bool = True,
    trusted_proxy_secret: str | None = None,
    now_provider: Callable[[], datetime] | None = None,
) -> Callable[..., AuthenticatedSession]:
    """Create a FastAPI dependency that authenticates via Bearer token or mTLS."""
    if (
        not allow_dev_defaults
        and token_verifier is None
        and mtls_verifier is None
        and legacy_authenticate is None
    ):
        raise ValueError(
            "ci/server mode requires an injected TokenVerifier, MTLSClientVerifier, "
            "or authenticate dependency"
        )
    default_tokens, default_mtls = (
        build_default_dev_principals() if allow_dev_defaults else ({}, {})
    )
    resolved_token_verifier = token_verifier or StaticTokenVerifier(default_tokens)
    resolved_mtls_verifier = mtls_verifier or StaticMTLSClientVerifier(default_mtls)
    resolve_now = now_provider or (lambda: datetime.now(UTC))

    def _validate_principal_freshness(principal: VerifiedPrincipal) -> None:
        now = resolve_now()
        if principal.auth_time is not None and principal.auth_time > now:
            raise ProblemException(
                status_code=401,
                title="Invalid Token Timestamp",
                detail="Authentication timestamp is in the future.",
                problem_type="https://sdlc.dev/problems/token-unauthorized",
                code="AUTH_TOKEN_EXPIRED",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if principal.token_expires_at is not None and principal.token_expires_at <= now:
            raise ProblemException(
                status_code=401,
                title="Expired Token",
                detail="The supplied authentication token has expired.",
                problem_type="https://sdlc.dev/problems/token-unauthorized",
                code="AUTH_TOKEN_EXPIRED",
                headers={"WWW-Authenticate": "Bearer"},
            )

    def authenticate_session(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),  # noqa: B008
    ) -> AuthenticatedSession:
        # 1. Check mTLS client certificate headers (set by TLS-terminating proxy / ingress).
        cert_verified = request.headers.get("X-Client-Cert-Verified", "").strip().lower()
        cert_issuer = request.headers.get("X-Client-Cert-Issuer", "").strip()
        cert_subject = request.headers.get("X-Client-Cert-Subject", "").strip()
        cert_fingerprint = request.headers.get("X-Client-Cert-Fingerprint", "").strip() or None

        if cert_verified == "true" and cert_issuer and cert_subject:
            if trusted_proxy_secret is not None:
                proxy_attestation = request.headers.get("X-Proxy-Attestation", "")
                if not hmac.compare_digest(
                    proxy_attestation.encode("utf-8"),
                    trusted_proxy_secret.encode("utf-8"),
                ):
                    raise ProblemException(
                        status_code=401,
                        title="Untrusted mTLS Proxy",
                        detail="mTLS headers rejected without valid proxy attestation.",
                        problem_type="https://sdlc.dev/problems/mtls-unauthorized",
                        code="AUTH_MTLS_UNTRUSTED_PROXY",
                        headers={"WWW-Authenticate": "Bearer"},
                    )
            elif not allow_dev_defaults:
                raise ProblemException(
                    status_code=401,
                    title="Untrusted mTLS Proxy",
                    detail="Server/CI mode requires trusted_proxy_secret for mTLS headers.",
                    problem_type="https://sdlc.dev/problems/mtls-unauthorized",
                    code="AUTH_MTLS_UNTRUSTED_PROXY",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            principal = resolved_mtls_verifier.verify_client_cert(
                issuer=cert_issuer,
                subject=cert_subject,
                fingerprint=cert_fingerprint,
            )
            if principal is None:
                raise ProblemException(
                    status_code=401,
                    title="Invalid Client Certificate",
                    detail="Presented mTLS client certificate is not bound to a known principal.",
                    problem_type="https://sdlc.dev/problems/mtls-unauthorized",
                    code="AUTH_MTLS_INVALID",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            _validate_principal_freshness(principal)
            request.state.authenticated_principal = principal
            return AuthenticatedSession(principal=principal, auth_method="mtls")

        # 2. Check Bearer token.
        if credentials is not None and credentials.scheme.lower() == "bearer":
            principal = resolved_token_verifier.verify_token(credentials.credentials)
            if principal is None:
                raise ProblemException(
                    status_code=401,
                    title="Invalid Bearer Token",
                    detail="The supplied bearer token is invalid or expired.",
                    problem_type="https://sdlc.dev/problems/token-unauthorized",
                    code="AUTH_TOKEN_INVALID",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            _validate_principal_freshness(principal)
            request.state.authenticated_principal = principal
            return AuthenticatedSession(principal=principal, auth_method="token")

        # 3. Optional injected legacy authenticator (if host wired one explicitly).
        if legacy_authenticate is not None:
            principal = legacy_authenticate()
            _validate_principal_freshness(principal)
            request.state.authenticated_principal = principal
            return AuthenticatedSession(principal=principal, auth_method="token")

        raise ProblemException(
            status_code=401,
            title="Authentication Required",
            detail="Provide a valid Bearer token or verified mTLS client certificate.",
            problem_type="https://sdlc.dev/problems/authentication-required",
            code="AUTH_REQUIRED",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return authenticate_session


def principal_summary_roles() -> tuple[Role, ...]:
    """Return all defined governance roles in deterministic order."""
    return tuple(ROLE_PERMISSIONS.keys())


def principal_permissions_for_roles(
    roles: frozenset[Role],
    explicit: frozenset[Permission],
    principal_type: PrincipalType,
) -> tuple[str, ...]:
    """Compute sorted effective permissions for API display."""
    if principal_type == "service_account":
        return tuple(sorted(explicit))
    derived: set[Permission] = set(explicit)
    for role in roles:
        derived.update(ROLE_PERMISSIONS.get(role, frozenset()))
    return tuple(sorted(derived))
