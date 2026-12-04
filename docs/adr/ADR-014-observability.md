# ADR-014: Observability and LLM Telemetry

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, SRE, Security
- Technical Story: REQ-021, REQ-022, REQ-023

## Context

The system needs run latency, cost, queue, scanner, policy, model, and gate telemetry.
LLM telemetry must not turn observability into a sensitive-data sink.

## Options Considered

1. Application logs and vendor dashboards separately.
2. OpenTelemetry plus Prometheus.
3. OpenTelemetry, Prometheus/Grafana, and Langfuse.
4. Send full prompts and outputs to each observability service.

## Decision

Adopt option 3.

- Tier 0: structured logs, run/correlation IDs, and health metrics.
- Tier 1: OpenTelemetry traces/metrics and Prometheus.
- Tier 2: Grafana dashboards, Langfuse for approved model traces, alerting, retention,
  and access controls.
- Record model/provider class, token count, cost, latency, policy version, scanner version,
  run ID, and outcome.
- Do not record raw prompts, output, source text, or secrets by default.
- Use sampling and retention policies for code-adjacent metadata.
- Export no repository payload in standard telemetry.

## Consequences

- Positive: Teams can measure gate latency and model cost independently.
- Positive: Privacy exposure remains bounded.
- Negative: Langfuse must be self-hosted or contractually approved.
- Mitigation: Disable trace payload capture and use approved identifiers only.

