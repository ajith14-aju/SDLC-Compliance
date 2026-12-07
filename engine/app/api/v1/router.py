"""Versioned /v1 FastAPI router for the IDE governance client. @req REQ-014 @req REQ-017"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Depends, Header, Query
from fastapi.responses import StreamingResponse

from app.api.v1.auth import AuthenticatedSession
from app.api.v1.errors import PROBLEM_MEDIA_TYPE, ProblemDetails
from app.api.v1.models import (
    AddCustomRuleResponse,
    CapabilitiesResponse,
    CustomComplianceRuleInput,
    EgressPolicyResponse,
    EgressPrepareRequest,
    EgressPrepareResponse,
    EvidenceBundleCreateRequest,
    EvidenceBundleCreateResponse,
    EvidenceBundleReportResponse,
    EvidenceBundleVerifyResponse,
    ExceptionApproveRequest,
    ExceptionCreateRequest,
    ExceptionItem,
    ExceptionListResponse,
    FileAnalysisRequest,
    FileAnalysisResponse,
    FindingFeedbackRequest,
    FindingFeedbackResponse,
    FindingsListResponse,
    GateStatusResponse,
    GoNoGoReportResponse,
    HealthResponse,
    NotificationAckResponse,
    NotificationsListResponse,
    PrincipalProfileResponse,
    ProjectInitRequest,
    ProjectInitResponse,
    ProjectRequirementsValidateRequest,
    ProjectRequirementsValidateResponse,
    RequirementAnalyzeRequest,
    RequirementAnalyzeResponse,
    RequirementDetail,
    RequirementListResponse,
    RolesListResponse,
    TraceabilityChainResponse,
    WorkspaceAnalysisJobResponse,
    WorkspaceAnalysisRequest,
)
from app.api.v1.service import DefaultEngineApiService

_PROBLEM_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    401: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    403: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    404: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    409: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    422: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
    429: {
        "model": ProblemDetails,
        "content": {
            PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetails"}}
        },
    },
}


def create_v1_router(
    service: DefaultEngineApiService,
    authenticate: Callable[..., AuthenticatedSession],
) -> APIRouter:
    """Create the /v1 API router with OpenAPI 3.1 contracts."""
    router = APIRouter(prefix="/v1", responses=_PROBLEM_RESPONSES)

    @router.get(
        "/health",
        response_model=HealthResponse,
        operation_id="getHealth",
        tags=["system"],
    )
    def get_health() -> HealthResponse:
        """Return API liveness and version."""
        return service.health()

    @router.get(
        "/capabilities",
        response_model=CapabilitiesResponse,
        operation_id="getCapabilities",
        tags=["system"],
    )
    def get_capabilities() -> CapabilitiesResponse:
        """Return run mode, authority, available councils, and catalog version."""
        return service.capabilities()

    @router.post(
        "/analysis/file",
        response_model=FileAnalysisResponse,
        operation_id="analyzeFile",
        tags=["analysis"],
    )
    def analyze_file(
        payload: FileAnalysisRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> FileAnalysisResponse:
        """Run fast deterministic analysis on a single file or diff."""
        del request_id
        return service.analyze_file(payload, session.principal)

    @router.post(
        "/analysis/workspace",
        response_model=WorkspaceAnalysisJobResponse,
        status_code=202,
        operation_id="startWorkspaceAnalysis",
        tags=["analysis"],
    )
    def start_workspace_analysis(
        payload: WorkspaceAnalysisRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> WorkspaceAnalysisJobResponse:
        """Start an async workspace council analysis job and return its SSE events URL."""
        del session, request_id
        return service.create_workspace_job(payload)

    @router.get(
        "/analysis/workspace/{job_id}/events",
        operation_id="streamWorkspaceAnalysisEvents",
        tags=["analysis"],
        responses={
            200: {
                "description": "Server-Sent Events stream of council progress.",
                "content": {
                    "text/event-stream": {
                        "schema": {"$ref": "#/components/schemas/CouncilProgressEvent"}
                    }
                },
            }
        },
    )
    async def stream_workspace_analysis_events(
        job_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> StreamingResponse:
        """Stream council progress events for an async workspace analysis job."""
        del session
        return StreamingResponse(
            service.stream_workspace_events(job_id),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @router.get(
        "/gates/{ref}",
        response_model=GateStatusResponse,
        operation_id="getGateStatus",
        tags=["gates"],
    )
    def get_gate_status(
        ref: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> GateStatusResponse:
        """Return current Block/Warn/Info gate state for a branch, PR, or release."""
        del session
        return service.get_gate_status(ref)

    @router.get(
        "/requirements",
        response_model=RequirementListResponse,
        operation_id="listRequirements",
        tags=["requirements"],
    )
    def list_requirements(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> RequirementListResponse:
        """List tracked requirements with pagination."""
        del session
        return service.list_requirements(limit=limit, offset=offset)

    @router.get(
        "/requirements/{req_id}",
        response_model=RequirementDetail,
        operation_id="getRequirement",
        tags=["requirements"],
    )
    def get_requirement(
        req_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> RequirementDetail:
        """Retrieve a single requirement by ID."""
        del session
        return service.get_requirement(req_id)

    @router.post(
        "/requirements/{req_id}/analyze",
        response_model=RequirementAnalyzeResponse,
        operation_id="analyzeRequirement",
        tags=["requirements"],
    )
    def analyze_requirement(
        req_id: str,
        payload: RequirementAnalyzeRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> RequirementAnalyzeResponse:
        """Analyze requirement ambiguity and measurable acceptance criteria."""
        del request_id
        return service.analyze_requirement(req_id, payload, session.principal)

    @router.get(
        "/traceability/{req_id}",
        response_model=TraceabilityChainResponse,
        operation_id="getTraceabilityChain",
        tags=["traceability"],
    )
    def get_traceability_chain(
        req_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> TraceabilityChainResponse:
        """Return forward and backward traceability chain for a requirement."""
        del session
        return service.get_traceability(req_id)

    @router.get(
        "/findings",
        response_model=FindingsListResponse,
        operation_id="listFindings",
        tags=["findings"],
    )
    def list_findings(
        stage: str | None = Query(default=None),
        control: str | None = Query(default=None),
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> FindingsListResponse:
        """List findings filtered by stage, control, or status with pagination."""
        del session
        return service.list_findings(
            stage=stage,
            control=control,
            status=status,
            limit=limit,
            offset=offset,
        )

    @router.post(
        "/findings/{finding_id}/feedback",
        response_model=FindingFeedbackResponse,
        operation_id="submitFindingFeedback",
        tags=["findings"],
    )
    def submit_finding_feedback(
        finding_id: str,
        payload: FindingFeedbackRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> FindingFeedbackResponse:
        """Record human feedback (false_positive or accepted_risk) for a finding."""
        del request_id
        return service.submit_finding_feedback(finding_id, payload, session.principal)

    @router.post(
        "/exceptions",
        response_model=ExceptionItem,
        status_code=201,
        operation_id="requestException",
        tags=["exceptions"],
    )
    def request_exception(
        payload: ExceptionCreateRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> ExceptionItem:
        """Request a time-bounded policy exception."""
        del request_id
        return service.create_exception(payload, session.principal)

    @router.post(
        "/exceptions/{exception_id}/approve",
        response_model=ExceptionItem,
        operation_id="approveException",
        tags=["exceptions"],
    )
    def approve_exception(
        exception_id: str,
        payload: ExceptionApproveRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> ExceptionItem:
        """Approve a pending policy exception (enforces separation of duty)."""
        del request_id
        return service.approve_exception(exception_id, payload, session.principal)

    @router.get(
        "/exceptions",
        response_model=ExceptionListResponse,
        operation_id="listExceptions",
        tags=["exceptions"],
    )
    def list_exceptions(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> ExceptionListResponse:
        """List policy exceptions with pagination."""
        del session
        return service.list_exceptions(limit=limit, offset=offset)

    @router.get(
        "/reports/go-no-go/{release}",
        response_model=GoNoGoReportResponse,
        operation_id="getGoNoGoReport",
        tags=["reports"],
    )
    def get_go_no_go_report(
        release: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> GoNoGoReportResponse:
        """Return the signed Go/No-Go release readiness report."""
        del session
        return service.get_go_no_go_report(release)

    @router.post(
        "/evidence/bundle",
        response_model=EvidenceBundleCreateResponse,
        status_code=201,
        operation_id="createEvidenceBundle",
        tags=["evidence"],
    )
    def create_evidence_bundle(
        payload: EvidenceBundleCreateRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> EvidenceBundleCreateResponse:
        """Assemble and Ed25519-sign a Requirement-to-Release evidence bundle."""
        del session, request_id
        return service.create_evidence_bundle(payload)

    @router.get(
        "/evidence/bundle/{bundle_id}/verify",
        response_model=EvidenceBundleVerifyResponse,
        operation_id="verifyEvidenceBundle",
        tags=["evidence"],
    )
    def verify_evidence_bundle(
        bundle_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> EvidenceBundleVerifyResponse:
        """Verify SHA-256 integrity and Ed25519 signature of an evidence bundle."""
        del session
        return service.verify_evidence_bundle(bundle_id)

    @router.get(
        "/evidence/bundle/{bundle_id}/report",
        response_model=EvidenceBundleReportResponse,
        operation_id="getEvidenceBundleReport",
        tags=["evidence"],
    )
    def get_evidence_bundle_report(
        bundle_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> EvidenceBundleReportResponse:
        """Return the read-only signed audit compliance report for an evidence bundle."""
        del session
        return service.get_evidence_bundle_report(bundle_id)

    @router.post(
        "/project/init",
        response_model=ProjectInitResponse,
        operation_id="initProjectGovernance",
        tags=["requirements"],
    )
    def init_project_governance_route(
        payload: ProjectInitRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> ProjectInitResponse:
        """Scaffold ProjectDescription, ProjectObjective, Requirements, and custom rules."""
        del session
        return service.init_project(payload)

    @router.post(
        "/project/rules",
        response_model=AddCustomRuleResponse,
        operation_id="addProjectCustomRule",
        tags=["governance"],
    )
    def add_project_custom_rule_route(
        payload: CustomComplianceRuleInput,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> AddCustomRuleResponse:
        """Save a custom compliance rule and immediately validate the codebase against it."""
        del session
        return service.add_project_custom_rule(payload)

    @router.post(
        "/project/requirements/validate",
        response_model=ProjectRequirementsValidateResponse,
        operation_id="validateProjectRequirements",
        tags=["requirements"],
    )
    def validate_project_requirements_route(
        payload: ProjectRequirementsValidateRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> ProjectRequirementsValidateResponse:
        """Assign OBJ/REQ IDs, verify alignment & drift, and check design-stage coverage."""
        del session
        return service.validate_project_requirements_stage(payload)

    @router.get(
        "/principals/me",
        response_model=PrincipalProfileResponse,
        operation_id="getCurrentPrincipal",
        tags=["identity"],
    )
    def get_current_principal(
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> PrincipalProfileResponse:
        """Return the authenticated principal's ID, roles, and permissions."""
        return service.get_principal_profile(session)

    @router.get(
        "/roles",
        response_model=RolesListResponse,
        operation_id="listRoles",
        tags=["identity"],
    )
    def list_roles(
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> RolesListResponse:
        """List all governance roles and their effective permissions."""
        del session
        return service.list_roles()

    @router.get(
        "/notifications",
        response_model=NotificationsListResponse,
        operation_id="listNotifications",
        tags=["notifications"],
    )
    def list_notifications(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> NotificationsListResponse:
        """List governance notifications with pagination."""
        del session
        return service.list_notifications(limit=limit, offset=offset)

    @router.post(
        "/notifications/{notification_id}/ack",
        response_model=NotificationAckResponse,
        operation_id="ackNotification",
        tags=["notifications"],
    )
    def ack_notification(
        notification_id: str,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> NotificationAckResponse:
        """Acknowledge a notification for the authenticated principal."""
        del request_id
        return service.ack_notification(notification_id, session.principal)

    @router.get(
        "/egress/policy",
        response_model=EgressPolicyResponse,
        operation_id="getEgressPolicy",
        tags=["egress"],
    )
    def get_egress_policy(
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
    ) -> EgressPolicyResponse:
        """Return the effective egress policy and recent egress audit events (read-only)."""
        del session
        return service.get_egress_policy()

    @router.post(
        "/egress/prepare",
        response_model=EgressPrepareResponse,
        operation_id="prepareEgress",
        tags=["egress"],
    )
    def prepare_egress(
        payload: EgressPrepareRequest,
        session: AuthenticatedSession = Depends(authenticate),  # noqa: B008
        request_id: str | None = Header(default=None, alias="Request-ID"),
    ) -> EgressPrepareResponse:
        """Evaluate egress classification, projection, and redaction on the engine."""
        del request_id
        return service.prepare_egress(payload, session.principal)

    return router
