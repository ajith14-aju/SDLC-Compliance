# ADR-002: Python Engine Runtime and Council Framework

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Backend, Platform
- Technical Story: REQ-018, REQ-020

## Context

The engine needs deterministic policy evaluation, schema validation, stateful council
graphs, asynchronous execution, OpenAPI access, and strong typing. It must run unchanged
in local, CI, server, and managed deployment modes.

## Options Considered

1. Node.js/TypeScript engine.
2. Python with FastAPI and Pydantic v2.
3. Separate services for API, graph orchestration, and policy.
4. Python monolith with deployable interfaces and adapters.

## Decision

Adopt Python 3.12 with FastAPI and Pydantic v2 for the engine, LangGraph for council
graphs, LiteLLM for model gateway routing, and OPA/Rego for policy decisions.

Use one deployable engine service with interfaces for store, queue, policy, signer,
ledger sink, scanner, identity, notification, and model gateway. Do not split services
until scaling or isolation measurements justify them.

Use Pydantic or JSON Schema validation at every external and council boundary. Deterministic
policy and scanner checks SHALL execute before LLM reasoning. LLM output SHALL NOT directly
change a deterministic pass/fail state.

## Consequences

- Positive: Python has the required FastAPI, Pydantic, LangGraph, scanner, and signing
  ecosystem support.
- Positive: OpenAPI provides a stable contract for the TypeScript extension.
- Negative: LangGraph state and OPA policy versions require explicit versioning and tests.
- Negative: A broad monolith may become harder to isolate until module boundaries are
  enforced.
- Mitigation: Enforce interface boundaries and contract tests from the first skeleton.

