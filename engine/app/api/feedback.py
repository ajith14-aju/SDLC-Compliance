"""Authenticated human feedback API for trust-pipeline precision metrics. @req REQ-030"""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.identity.principals import VerifiedPrincipal
from app.identity.roles import AuthorizationError, require_permission
from app.orchestrator.trust_feedback import (
    FeedbackRecord,
    TrustFeedbackStore,
    UnknownTrustFinding,
)

FeedbackKind = Literal["false_positive", "accepted_risk"]


class HumanFeedbackRequest(BaseModel):
    """Feedback content; workspace and principal identity come from authentication."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=200)
    feedback: FeedbackKind
    reason: str = Field(min_length=1, max_length=4000)


class TrustFeedbackMetrics(BaseModel):
    """Precision metric based on the latest feedback per finding and control."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    false_positive_rate_by_control: dict[str, float]


class HumanFeedbackResponse(BaseModel):
    """Persisted feedback and refreshed metrics; this does not change gate decisions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    record: FeedbackRecord
    metrics: TrustFeedbackMetrics


def create_feedback_router(
    store: TrustFeedbackStore,
    authenticate: Callable[[], VerifiedPrincipal],
) -> APIRouter:
    """Create feedback routes using the host's verified principal/workspace dependency."""
    router = APIRouter(prefix="/feedback", tags=["trust"])

    @router.post("", response_model=HumanFeedbackResponse)
    def submit_feedback(
        request: HumanFeedbackRequest,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> HumanFeedbackResponse:
        """Append one authenticated label and return refreshed workspace metrics."""
        try:
            require_permission(principal, "feedback:write")
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        try:
            record = store.record_feedback(
                principal.workspace_id,
                request.finding_id,
                request.feedback,
                request.reason,
                principal.principal_id,
            )
        except UnknownTrustFinding as error:
            raise HTTPException(status_code=404, detail="finding is not available") from error
        return HumanFeedbackResponse(
            record=record,
            metrics=TrustFeedbackMetrics(
                false_positive_rate_by_control=store.false_positive_rates(principal.workspace_id)
            ),
        )

    @router.get("/metrics", response_model=TrustFeedbackMetrics)
    def feedback_metrics(
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> TrustFeedbackMetrics:
        """Return precision metrics limited to the authenticated workspace."""
        return TrustFeedbackMetrics(
            false_positive_rate_by_control=store.false_positive_rates(principal.workspace_id)
        )

    return router
