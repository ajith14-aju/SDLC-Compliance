"""RBAC-protected approval endpoint bound to server-owned request state. @req REQ-011"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException

from app.identity.principals import VerifiedPrincipal
from app.identity.roles import AuthorizationError
from app.identity.signed_approvals import (
    ApprovalRequestStore,
    ApprovalService,
    SignedApprovalRecord,
)


def create_approval_router(
    service: ApprovalService,
    requests: ApprovalRequestStore,
    authenticate: Callable[[], VerifiedPrincipal],
    *,
    now_provider: Callable[[], datetime] | None = None,
) -> APIRouter:
    """Create the approval route; clients can submit only the server-side request ID."""
    router = APIRouter(prefix="/approvals", tags=["identity"])
    get_now = now_provider or (lambda: datetime.now(UTC))

    @router.post("/{request_id}/approve", response_model=SignedApprovalRecord)
    def approve_request(
        request_id: str,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> SignedApprovalRecord:
        """Authorize, sign, and ledger-record one independent human approval."""
        request = requests.get(request_id)
        if request is None:
            raise HTTPException(status_code=404, detail="approval request is not available")
        try:
            return service.approve(request, principal, now=get_now())
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    return router
