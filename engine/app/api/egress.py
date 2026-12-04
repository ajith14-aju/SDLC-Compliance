"""Authenticated policy endpoint for all uncontrolled consumers. @req REQ-023"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, Depends, HTTPException

from app.egress.gate import EgressDecision, EgressGate, EgressRequest
from app.identity.principals import VerifiedPrincipal
from app.identity.roles import AuthorizationError, require_permission


def create_egress_router(
    gate: EgressGate,
    authenticate: Callable[[], VerifiedPrincipal],
) -> APIRouter:
    """Create the egress endpoint only when the host supplies its auth dependency."""
    router = APIRouter(prefix="/egress", tags=["privacy"])

    @router.post("/prepare", response_model=EgressDecision)
    def prepare_payload(
        request: EgressRequest,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> EgressDecision:
        """Return an approved projection; this route itself never sends the payload."""
        try:
            require_permission(principal, "egress:prepare")
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        return gate.prepare(request)

    return router
