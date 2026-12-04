"""SRE & FinOps tests: OTel tracing, Langfuse redaction, metrics, alerts, and 100-PR load test."""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml
from app.api.v1.middleware import SlidingWindowRateLimiter
from app.egress.classify import DetectionSpan
from app.egress.redact import Redactor
from app.main import create_app
from app.observability import (
    FinOpsControlPolicy,
    GovernanceMetricsRegistry,
    LangfuseSelfHostedTracer,
    format_traceparent,
    parse_traceparent,
    select_model_tier,
    start_span,
)
from fastapi.testclient import TestClient

_REPO_ROOT = Path(__file__).resolve().parents[2]


def test_otel_traceparent_propagation_and_prometheus_metrics() -> None:
    """Verify W3C traceparent propagation across extension -> engine and /metrics."""
    ext_ctx, ext_span = start_span(service="extension", name="command.checkFile")
    tp_header = format_traceparent(ext_ctx.trace_id, ext_ctx.parent_span_id)
    assert parse_traceparent(tp_header) is not None

    registry = GovernanceMetricsRegistry()
    registry.record_llm_usage(tokens=450, cost_usd=0.0012, run_id="run-1", pr_id="PR-1", rounds=2)
    registry.record_cache_lookup(hit=True)
    registry.record_cache_lookup(hit=False)
    registry.record_escalation()
    registry.set_queue_depth(3)

    client = TestClient(create_app(metrics_registry=registry))
    resp = client.get("/v1/health", headers={"traceparent": tp_header})
    assert resp.status_code == 200
    returned_tp = resp.headers.get("traceparent")
    assert returned_tp is not None
    parsed = parse_traceparent(returned_tp)
    assert parsed is not None
    assert parsed.trace_id == ext_span.trace_id

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    body = metrics_resp.text
    assert "sdlc_tokens_total 450" in body
    assert "sdlc_escalations_total 1" in body
    assert "sdlc_cache_hit_rate 0.5" in body
    assert "sdlc_queue_depth 3" in body
    assert "sdlc_gate_latency_p95_ms" in body


class _NoopDetector:
    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


def test_langfuse_self_hosted_redacts_in_model_b() -> None:
    """Verify Langfuse self-hosted tracer redacts secrets in Model B mode."""
    redactor = Redactor(
        b"0" * 32,
        secret_detector=_NoopDetector(),
        pii_detector=_NoopDetector(),
    )
    tracer = LangfuseSelfHostedTracer(host_url="http://127.0.0.1:3000", redactor=redactor)
    secret_prompt = 'Review AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"'
    event_b = tracer.record(
        trace_id="a" * 32,
        span_name="council.security",
        model_id="modelB/zero-retention",
        mode="modelB",
        prompt_text=secret_prompt,
        output_text="Found secret AKIAIOSFODNN7EXAMPLE",
        tokens=120,
        cost_usd=0.0005,
    )
    assert event_b.redacted is True
    assert "AKIAIOSFODNN7EXAMPLE" not in event_b.prompt_text
    assert "AKIAIOSFODNN7EXAMPLE" not in event_b.output_text


def test_finops_right_sizing_and_grafana_alert_manifests() -> None:
    """Verify model right-sizing controls and valid Grafana dashboard + Prometheus alerts."""
    policy = FinOpsControlPolicy()
    assert policy.deterministic_first is True
    assert policy.diff_only_analysis is True
    assert policy.content_hash_cache_enabled is True

    fast_triage = select_model_tier(trigger="pr_sync", escalated=False, policy=policy)
    assert fast_triage.tier == "fast"
    assert fast_triage.model_id == "local/triage-small"

    escalated_full = select_model_tier(trigger="merge_gate", escalated=True, policy=policy)
    assert escalated_full.tier == "full"
    assert escalated_full.model_id == "local/reasoning-large"

    dash = json.loads(
        (_REPO_ROOT / "infra" / "observability" / "grafana-dashboard.json").read_text("utf-8")
    )
    assert len(dash["panels"]) >= 6

    alerts = yaml.safe_load(
        (_REPO_ROOT / "infra" / "observability" / "prometheus-alerts.yml").read_text("utf-8")
    )
    alert_names = {r["alert"] for r in alerts["groups"][0]["rules"]}
    assert {
        "SdlcBudgetBurnHigh",
        "SdlcEscalationSpike",
        "SdlcLedgerVerificationFailure",
    }.issubset(alert_names)


def test_load_100_concurrent_pr_fast_tier_p95() -> None:
    """Execute 100 concurrent fast-tier PR file-analysis requests and measure p95 latency."""
    registry = GovernanceMetricsRegistry()
    client = TestClient(
        create_app(
            metrics_registry=registry,
            v1_rate_limiter=SlidingWindowRateLimiter(max_requests=10_000, window_seconds=60.0),
        )
    )
    headers = {"Authorization": "Bearer sdlc-dev-token"}
    payload = {
        "file_path": "src/service.py",
        "content": "# @req REQ-004\ndef add(a: int, b: int) -> int:\n    return a + b\n",
    }

    def _one_pr(idx: int) -> float:
        del idx
        t0 = time.perf_counter()
        resp = client.post("/v1/analysis/file", headers=headers, json=payload)
        assert resp.status_code == 200
        return (time.perf_counter() - t0) * 1000.0

    with ThreadPoolExecutor(max_workers=100) as pool:
        latencies = list(pool.map(_one_pr, range(100)))

    assert len(latencies) == 100
    sorted_lat = sorted(latencies)
    p95_ms = sorted_lat[94]
    snap = registry.snapshot()
    print(
        f"100-concurrent-PR fast-tier p95_ms={p95_ms:.2f} "
        f"engine_p95_ms={snap.gate_latency_p95_ms:.2f}"
    )
    assert snap.gate_latency_count == 100
    assert p95_ms < 5000.0
