"""SRE & FinOps observability: OpenTelemetry tracing, Langfuse, and metrics. @req REQ-022"""

from app.observability.controls import FinOpsControlPolicy, ModelTierDecision, select_model_tier
from app.observability.metrics import GovernanceMetricsRegistry, MetricsSnapshot
from app.observability.tracing import (
    LangfuseSelfHostedTracer,
    LangfuseTraceEvent,
    SpanRecord,
    TraceContext,
    format_traceparent,
    parse_traceparent,
    start_span,
)

__all__ = [
    "FinOpsControlPolicy",
    "GovernanceMetricsRegistry",
    "LangfuseSelfHostedTracer",
    "LangfuseTraceEvent",
    "MetricsSnapshot",
    "ModelTierDecision",
    "SpanRecord",
    "TraceContext",
    "format_traceparent",
    "parse_traceparent",
    "select_model_tier",
    "start_span",
]
