# ADR-004: Redis, Arq, and OPA Runtime Strategy

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Backend, Platform
- Technical Story: REQ-006, REQ-010, REQ-018

## Context

Runs can be long-running and must be idempotent. Policy decisions must be explainable,
versioned, and testable. The skeleton must run with no external queue.

## Options Considered

1. Direct synchronous execution only.
2. In-process queue in Tier 0 and Redis/Arq in Tier 1/2.
3. Celery/RabbitMQ.
4. OPA only for policy and no application queue.

## Decision

Use an in-process queue behind a Queue interface in Tier 0. Adopt Redis plus Arq for Tier 1
and a scaled worker plus dead-letter strategy for Tier 2.

Adopt OPA/Rego behind the existing `Policy.decide(finding, control)` interface for
the walking skeleton and all subsequent tiers. Tier 0 invokes the pinned OPA binary
against the trusted Rego source; missing OPA, invalid policy output, or evaluation
errors fail the gate rather than selecting a success-shaped fallback. Use signed,
versioned policy bundles in production. Use idempotency keys for run and ledger
operations.

OPA SHALL receive finding, control, stage, context, and effective exception as inputs.
OPA SHALL return a Block/Warn/Info decision and reason.

## Consequences

- Positive: The engine can grow without rewriting callers.
- Positive: Policy changes do not require application code changes.
- Negative: Rego bundle distribution and cache invalidation require version controls.
- Mitigation: Add bundle hashes, policy tests, signed bundles, and rollback procedures.

