"""RBAC-protected exception and offline break-glass API. @req REQ-011"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException

from app.identity.break_glass import (
    AuthorResolver,
    BreakGlassReconciliation,
    BreakGlassRequest,
    BreakGlassRequestInput,
    BreakGlassService,
)
from app.identity.exceptions import (
    OverrideRequest,
    OverrideRequestInput,
    OverrideService,
)
from app.identity.principals import VerifiedPrincipal
from app.identity.roles import AuthorizationError, require_permission
from app.policy.models import ExceptionProjection


def create_exception_router(
    overrides: OverrideService,
    break_glass: BreakGlassService,
    authors: AuthorResolver,
    authenticate: Callable[[], VerifiedPrincipal],
    *,
    now_provider: Callable[[], datetime] | None = None,
) -> APIRouter:
    """Create override and break-glass routes with all identities server-derived."""
    router = APIRouter(tags=["exceptions"])
    get_now = now_provider or (lambda: datetime.now(UTC))

    @router.post("/exceptions", response_model=OverrideRequest, status_code=201)
    def create_override(
        payload: OverrideRequestInput,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> OverrideRequest:
        try:
            return overrides.request(payload, principal, now=get_now())
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    @router.post("/exceptions/{request_id}/approve", response_model=OverrideRequest)
    def approve_override(
        request_id: str,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> OverrideRequest:
        try:
            return overrides.approve(request_id, principal, now=get_now())
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    @router.get("/exceptions", response_model=tuple[ExceptionProjection, ...])
    def list_exceptions(
        _principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> tuple[ExceptionProjection, ...]:
        try:
            return overrides.projections(now=get_now())
        except ValueError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error

    @router.post("/break-glass", response_model=BreakGlassRequest, status_code=201)
    def request_break_glass(
        payload: BreakGlassRequestInput,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> BreakGlassRequest:
        author = authors.resolve_author(payload.run_id)
        if author is None:
            raise HTTPException(status_code=409, detail="run author identity is unresolved")
        try:
            return break_glass.request(payload, principal, author, now=get_now())
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error

    @router.post(
        "/break-glass/reconcile",
        response_model=tuple[BreakGlassReconciliation, ...],
    )
    def reconcile_break_glass(
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> tuple[BreakGlassReconciliation, ...]:
        try:
            require_permission(principal, "ledger:reconcile")
            return break_glass.reconcile(now=get_now())
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error

    return router
