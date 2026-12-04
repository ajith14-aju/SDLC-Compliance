"""Role and permission checks for every state-changing API. @req REQ-014"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from app.identity.principals import Permission, PrincipalType, Role, RoleBinding, VerifiedPrincipal

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    "developer": frozenset(),
    "tech_lead": frozenset({"feedback:write", "approval:write"}),
    "security_engineer": frozenset(
        {"feedback:write", "approval:write", "break_glass:invoke", "egress:prepare"}
    ),
    "release_manager": frozenset(
        {"feedback:write", "approval:write", "break_glass:invoke", "egress:prepare"}
    ),
    "compliance_officer": frozenset(
        {
            "feedback:write",
            "approval:write",
            "break_glass:invoke",
            "role_binding:manage",
            "egress:prepare",
        }
    ),
    "auditor": frozenset(),
    "platform_admin": frozenset({"break_glass:invoke", "role_binding:manage", "egress:prepare"}),
}


class AuthorizationError(PermissionError):
    """Raised when a verified principal lacks an eligible role or permission."""


def effective_roles(
    principal_id: str,
    bindings: Iterable[RoleBinding],
    *,
    scope: str,
    now: datetime,
) -> frozenset[Role]:
    """Return only approved, unexpired roles matching the requested scope."""
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("role evaluation time must include a timezone")
    return frozenset(
        binding.role
        for binding in bindings
        if binding.principal_id == principal_id
        and binding.review_status == "approved"
        and binding.expires_at > now
        and (binding.scope == "*" or binding.scope == scope)
    )


def require_permission(principal: VerifiedPrincipal, permission: Permission) -> None:
    """Reject unresolved, non-human, or unprivileged actors for a mutation."""
    if permission == "gate:transition":
        if principal.principal_type != "service_account" or permission not in principal.permissions:
            raise AuthorizationError(
                "only an authorized CI/server service account may publish gates"
            )
        return
    if principal.principal_type == "service_account":
        if permission in principal.permissions:
            return
        raise AuthorizationError(f"service account lacks required permission: {permission}")
    if principal.principal_type != "human":
        raise AuthorizationError("only a verified human principal may perform this action")
    if not any(permission in ROLE_PERMISSIONS[role] for role in principal.roles):
        raise AuthorizationError(f"principal lacks required permission: {permission}")


def require_role(principal: VerifiedPrincipal, roles: Iterable[Role]) -> Role:
    """Return the matching role or reject service accounts, bots, and unassigned users."""
    if principal.principal_type != "human":
        raise AuthorizationError("service accounts and bots cannot perform human approvals")
    matches = principal.roles.intersection(roles)
    if not matches:
        raise AuthorizationError("principal lacks a role required for this action")
    return sorted(matches)[0]


def reject_non_human(principal_type: PrincipalType) -> None:
    """Enforce that only a human principal may approve an exception or override."""
    if principal_type != "human":
        raise AuthorizationError("service accounts and bots can never approve")
