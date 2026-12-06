"""FastAPI application entry point."""

import asyncio
import os
import secrets
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import datetime
from functools import partial
from time import perf_counter
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import PlainTextResponse

from app.api.approvals import create_approval_router
from app.api.exceptions import create_exception_router
from app.api.feedback import create_feedback_router
from app.api.gate import GateResultPublisher, GateRunResolver, create_gate_router
from app.api.health import router as health_router
from app.api.hooks import create_github_webhook_router
from app.api.v1 import (
    DefaultEngineApiService,
    IdempotencyStore,
    MTLSClientVerifier,
    RateLimiter,
    TokenVerifier,
    V1ApiMiddleware,
    create_v1_authenticator,
    create_v1_router,
    register_problem_handlers,
)
from app.connectors.github_app import (
    EventDispatcher,
    GitHubAppWebhookVerifier,
    WebhookInbox,
)
from app.councils.hybrid import HybridCouncil
from app.egress.classify import DataClassifier
from app.egress.gate import EgressGate, EgressPolicy, InMemoryEgressAuditSink
from app.egress.redact import Redactor
from app.gates.service import GateMode, GateService
from app.identity.break_glass import AuthorResolver, BreakGlassService
from app.identity.exceptions import OverrideService
from app.identity.principals import VerifiedPrincipal
from app.identity.signed_approvals import ApprovalRequestStore, ApprovalService
from app.llm import (
    OLLAMA_PROVIDER_ID,
    AgentModelAssignment,
    LLMGateway,
    LLMProvider,
    create_default_ollama_assignments,
    create_default_ollama_providers,
    create_llm_gateway,
    ensure_ollama_running,
)
from app.llm.judge import DEFAULT_JUDGE_AGENT_ID, GatewayJudgeModel, IndependentJudge
from app.observability.metrics import GovernanceMetricsRegistry
from app.observability.tracing import format_traceparent, parse_traceparent, start_span
from app.orchestrator.trust_feedback import TrustFeedbackStore


def _bind_llm_components(application: FastAPI, gateway: LLMGateway | None) -> None:
    """Bind the same optional gateway into the app's council and judge components."""
    application.state.llm_gateway = gateway
    application.state.hybrid_council_factory = (
        partial(HybridCouncil, llm_gateway=gateway) if gateway is not None else None
    )
    application.state.independent_judge = (
        IndependentJudge(GatewayJudgeModel(gateway, DEFAULT_JUDGE_AGENT_ID))
        if gateway is not None
        else None
    )


def _llm_auto_init_disabled() -> bool:
    """Return whether runtime configuration explicitly suppresses automatic LLM startup."""
    return os.environ.get("SDLC_DISABLE_LLM") == "1" or "PYTEST_CURRENT_TEST" in os.environ


def _create_default_llm_redactor() -> Redactor:
    """Create a local redactor with an ephemeral, cryptographically random key."""
    return Redactor(secrets.token_bytes(32))


def _create_default_llm_egress_gate(redactor: Redactor) -> EgressGate:
    """Create a local-only bootstrap gate; its in-memory audit sink is NOT FOR PRODUCTION."""
    return EgressGate(
        DataClassifier(),
        redactor,
        InMemoryEgressAuditSink(),
        policy=EgressPolicy(
            enabled=True,
            third_party_zero_retention_terms_configured=(
                os.getenv("SDLC_THIRD_PARTY_ZERO_RETENTION", "").lower()
                in {"1", "true", "yes"}
            ),
            allow_snippets_nonsensitive=False,
        ),
    )


def create_app(
    *,
    feedback_store: TrustFeedbackStore | None = None,
    authenticate: Callable[[], VerifiedPrincipal] | None = None,
    approval_service: ApprovalService | None = None,
    approval_requests: ApprovalRequestStore | None = None,
    approval_now_provider: Callable[[], datetime] | None = None,
    override_service: OverrideService | None = None,
    break_glass_service: BreakGlassService | None = None,
    gate_authors: AuthorResolver | None = None,
    exception_now_provider: Callable[[], datetime] | None = None,
    github_webhook_verifier: GitHubAppWebhookVerifier | None = None,
    github_webhook_inbox: WebhookInbox | None = None,
    github_event_dispatcher: EventDispatcher | None = None,
    github_result_publisher: GateResultPublisher | None = None,
    gate_service: GateService | None = None,
    gate_runs: GateRunResolver | None = None,
    gate_mode: GateMode | None = None,
    v1_service: DefaultEngineApiService | None = None,
    v1_token_verifier: TokenVerifier | None = None,
    v1_mtls_verifier: MTLSClientVerifier | None = None,
    v1_rate_limiter: RateLimiter | None = None,
    v1_idempotency_store: IdempotencyStore | None = None,
    metrics_registry: GovernanceMetricsRegistry | None = None,
    enable_mcp: bool = False,
    llm_gateway: LLMGateway | None = None,
    llm_providers: Mapping[str, LLMProvider] | None = None,
    llm_assignments: Mapping[str, AgentModelAssignment] | None = None,
    llm_egress_gate: EgressGate | None = None,
    llm_redactor: Redactor | None = None,
) -> FastAPI:
    """Build APIs with injected services and optional managed LLM startup.

    Pass a gateway created by ``app.llm.create_llm_gateway`` to enable council/judge LLM
    components. Otherwise startup builds one from explicit configuration or safe local
    Ollama defaults, unless LLM startup is disabled or running under pytest.
    @req REQ-014
    @req REQ-031
    """
    approvals_configured = approval_service is not None or approval_requests is not None
    if approvals_configured and (
        approval_service is None or approval_requests is None or authenticate is None
    ):
        raise ValueError("approval service, request store, and verified auth are required together")
    if feedback_store is not None and authenticate is None:
        raise ValueError("feedback storage requires verified authentication")
    exceptions_configured = (
        override_service is not None or break_glass_service is not None or gate_authors is not None
    )
    if exceptions_configured and (
        override_service is None
        or break_glass_service is None
        or gate_authors is None
        or authenticate is None
    ):
        raise ValueError(
            "override service, break-glass service, run author resolver, "
            "and verified auth are required"
        )
    gate_configured = gate_service is not None or gate_runs is not None or gate_mode is not None
    if github_result_publisher is not None and not gate_configured:
        raise ValueError("GitHub result publication requires the authoritative gate API")
    if gate_configured and (
        gate_service is None
        or gate_runs is None
        or gate_mode not in {"ci", "server"}
        or authenticate is None
    ):
        raise ValueError(
            "gate service, run resolver, CI/server mode, and verified auth are required"
        )
    webhook_configured = (
        github_webhook_verifier is not None
        or github_webhook_inbox is not None
        or github_event_dispatcher is not None
    )
    if webhook_configured and (
        github_webhook_verifier is None
        or github_webhook_inbox is None
        or github_event_dispatcher is None
    ):
        raise ValueError(
            "GitHub webhook verifier, durable inbox, and orchestrator dispatcher "
            "are required together"
        )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
        resolved_gateway = llm_gateway
        if resolved_gateway is None and not _llm_auto_init_disabled():
            resolved_providers = (
                llm_providers if llm_providers is not None else create_default_ollama_providers()
            )
            resolved_assignments = (
                llm_assignments
                if llm_assignments is not None
                else create_default_ollama_assignments()
            )
            resolved_redactor = (
                llm_redactor if llm_redactor is not None else _create_default_llm_redactor()
            )
            resolved_egress_gate = (
                llm_egress_gate
                if llm_egress_gate is not None
                else _create_default_llm_egress_gate(resolved_redactor)
            )
            uses_ollama = any(
                OLLAMA_PROVIDER_ID in (assignment.primary_provider_id, assignment.local_provider_id)
                for assignment in resolved_assignments.values()
            )
            if uses_ollama:
                await asyncio.to_thread(ensure_ollama_running)
            resolved_gateway = create_llm_gateway(
                providers=resolved_providers,
                assignments=resolved_assignments,
                egress_gate=resolved_egress_gate,
                redactor=resolved_redactor,
            )
        _bind_llm_components(application, resolved_gateway)
        yield

    application = FastAPI(
        title="Council SDLC Governance Engine",
        version="0.1.0",
        description=(
            "Authoritative SDLC governance engine API with OpenAPI 3.1 contract for IDE clients."
        ),
        lifespan=lifespan,
    )
    application.openapi_version = "3.1.0"
    _bind_llm_components(application, llm_gateway)
    register_problem_handlers(application)
    application.add_middleware(
        V1ApiMiddleware,
        rate_limiter=v1_rate_limiter,
        idempotency_store=v1_idempotency_store,
    )
    application.include_router(health_router)
    resolved_v1_service = v1_service or DefaultEngineApiService(
        mode=gate_mode or "local",
        feedback_store=feedback_store,
        llm_gateway_provider=lambda: getattr(application.state, "llm_gateway", None),
    )
    v1_auth = create_v1_authenticator(
        token_verifier=v1_token_verifier,
        mtls_verifier=v1_mtls_verifier,
        legacy_authenticate=authenticate,
        allow_dev_defaults=(gate_mode is None or gate_mode == "local"),
    )
    application.include_router(create_v1_router(resolved_v1_service, v1_auth))
    if enable_mcp:
        from app.api.mcp import build_mcp_server

        mcp_server, _ = build_mcp_server(service=resolved_v1_service)
        application.mount("/mcp", mcp_server.streamable_http_app())
    if feedback_store is not None:
        if authenticate is None:
            raise RuntimeError("verified authentication configuration was lost")
        application.include_router(create_feedback_router(feedback_store, authenticate))
    if approvals_configured:
        if approval_service is None or approval_requests is None or authenticate is None:
            raise RuntimeError("approval route configuration was lost")
        application.include_router(
            create_approval_router(
                approval_service,
                approval_requests,
                authenticate,
                now_provider=approval_now_provider,
            )
        )
    if exceptions_configured:
        if (
            override_service is None
            or break_glass_service is None
            or gate_authors is None
            or authenticate is None
        ):
            raise RuntimeError("exception route configuration was lost")
        application.include_router(
            create_exception_router(
                override_service,
                break_glass_service,
                gate_authors,
                authenticate,
                now_provider=exception_now_provider,
            )
        )
    if gate_configured:
        if gate_service is None or gate_runs is None or gate_mode is None or authenticate is None:
            raise RuntimeError("gate API configuration was lost")
        application.include_router(
            create_gate_router(
                gate_service,
                gate_runs,
                authenticate,
                mode=gate_mode,
                github_publisher=github_result_publisher,
            )
        )
    if webhook_configured:
        if (
            github_webhook_verifier is None
            or github_webhook_inbox is None
            or github_event_dispatcher is None
        ):
            raise RuntimeError("GitHub webhook configuration was lost")
        application.include_router(
            create_github_webhook_router(
                github_webhook_verifier,
                github_webhook_inbox,
                github_event_dispatcher,
            )
        )

    def custom_openapi() -> dict[str, Any]:
        if application.openapi_schema is not None:
            return application.openapi_schema
        schema = get_openapi(
            title=application.title,
            version=application.version,
            openapi_version="3.1.0",
            description=application.description,
            routes=application.routes,
        )
        components = schema.setdefault("components", {})
        schemas = components.setdefault("schemas", {})
        if "CouncilProgressEvent" not in schemas:
            from app.api.v1.models import CouncilProgressEvent

            schemas["CouncilProgressEvent"] = CouncilProgressEvent.model_json_schema(
                ref_template="#/components/schemas/{model}"
            )
        security_schemes = components.setdefault("securitySchemes", {})
        security_schemes["BearerAuth"] = {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "OIDC or personal access bearer token.",
        }
        security_schemes["MutualTLS"] = {
            "type": "mutualTLS",
            "description": "Verified client certificate (mTLS) presented at TLS termination.",
        }
        schema["security"] = [{"BearerAuth": []}, {"MutualTLS": []}]
        paths = schema.get("paths", {})
        for public_path in ("/health", "/v1/health", "/v1/capabilities"):
            path_item = paths.get(public_path)
            if isinstance(path_item, dict):
                for op in path_item.values():
                    if isinstance(op, dict):
                        op["security"] = []
        application.openapi_schema = schema
        return schema

    resolved_metrics = metrics_registry or GovernanceMetricsRegistry()

    @application.middleware("http")
    async def _trace_and_metrics_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        parent_ctx = parse_traceparent(request.headers.get("traceparent"))
        child_ctx, _ = start_span(
            service="engine",
            name=f"{request.method} {request.url.path}",
            parent=parent_ctx,
        )
        t0 = perf_counter()
        response = await call_next(request)
        elapsed_ms = (perf_counter() - t0) * 1000.0
        if request.url.path.startswith("/v1/"):
            resolved_metrics.record_gate_latency(elapsed_ms)
        response.headers.setdefault(
            "traceparent",
            format_traceparent(child_ctx.trace_id, child_ctx.parent_span_id),
        )
        return response

    @application.get("/metrics", include_in_schema=False)
    def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            resolved_metrics.export_prometheus(),
            media_type="text/plain; version=0.0.4",
        )

    application.openapi = custom_openapi  # type: ignore[method-assign]
    return application


app = create_app()
