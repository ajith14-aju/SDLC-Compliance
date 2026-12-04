"""Service-account-only endpoint for authoritative gate publication. @req REQ-006 @req REQ-031"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.connectors.github_app_api import (
    GitHubAppAPIError,
    GitHubPublicationResult,
)
from app.gates.service import (
    GateCategory,
    GateMode,
    GateRunner,
    GateService,
    GateTransition,
    GateTransitionReport,
)
from app.identity.principals import VerifiedPrincipal
from app.identity.roles import AuthorizationError, require_permission


class GateTransitionRequest(BaseModel):
    """Untrusted API request; gate category and control mapping come from server state."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    run_id: str = Field(min_length=1, max_length=200)
    transition: GateTransition


@dataclass(frozen=True, slots=True)
class PreparedGateRun:
    """Trusted server-resolved evaluator and policy metadata for one run transition."""

    runner: GateRunner
    category: GateCategory
    unavailable_control_id: str
    github_repository: str | None = None
    head_sha: str | None = None
    pull_request_number: int | None = None


class GateRunResolver(Protocol):
    """Look up policy category and evidence runner from authoritative run state."""

    def resolve(self, run_id: str, transition: GateTransition) -> PreparedGateRun | None:
        """Return server-owned run state or None when the run/transition is unknown."""


class GateResultPublisher(Protocol):
    """Publisher that carries a completed authoritative gate result to GitHub."""

    def publish(
        self,
        report: GateTransitionReport,
        *,
        repository: str,
        head_sha: str,
        pull_number: int | None,
    ) -> GitHubPublicationResult:
        """Publish only an egress-approved summary and return its publication receipt."""


def create_gate_router(
    service: GateService,
    runs: GateRunResolver,
    authenticate: Callable[[], VerifiedPrincipal],
    *,
    mode: GateMode,
    github_publisher: GateResultPublisher | None = None,
) -> APIRouter:
    """Mount blocking gate publication only for CI/server service identities."""
    if mode == "local":
        raise ValueError("the authoritative gate API cannot run in local mode")
    router = APIRouter(prefix="/gate", tags=["governance"])

    @router.post("/transitions", response_model=GateTransitionReport)
    def evaluate_transition(
        request: GateTransitionRequest,
        principal: VerifiedPrincipal = Depends(authenticate),  # noqa: B008
    ) -> GateTransitionReport:
        """Evaluate trusted state and publish a deterministic transition decision."""
        try:
            require_permission(principal, "gate:transition")
        except AuthorizationError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        prepared = runs.resolve(request.run_id, request.transition)
        if prepared is None:
            raise HTTPException(status_code=404, detail="run transition is not available")
        report = service.transition(
            run_id=request.run_id,
            mode=mode,
            transition=request.transition,
            category=prepared.category,
            runner=prepared.runner,
            unavailable_control_id=prepared.unavailable_control_id,
        )
        if prepared.github_repository is None:
            if prepared.head_sha is not None or prepared.pull_request_number is not None:
                raise HTTPException(
                    status_code=503,
                    detail="incomplete trusted GitHub publication metadata",
                )
            return report
        if github_publisher is None:
            raise HTTPException(status_code=503, detail="GitHub result publisher is unavailable")
        if prepared.head_sha is None:
            raise HTTPException(status_code=503, detail="GitHub check has no trusted commit SHA")
        try:
            publication: GitHubPublicationResult = github_publisher.publish(
                report,
                repository=prepared.github_repository,
                head_sha=prepared.head_sha,
                pull_number=prepared.pull_request_number,
            )
        except (GitHubAppAPIError, OSError, RuntimeError, ValueError) as error:
            raise HTTPException(
                status_code=503, detail="GitHub result publication failed"
            ) from error
        if not publication.egress.allowed:
            raise HTTPException(
                status_code=503, detail="GitHub result was blocked by egress policy"
            )
        return report

    return router
