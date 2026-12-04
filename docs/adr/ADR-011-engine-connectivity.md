# ADR-011: Engine Connectivity by Deployment Mode

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Extension, Platform
- Technical Story: REQ-013, REQ-017

## Context

The extension must reach local, CI, Model A, and Model B engine deployments without
embedding engine decisions or credentials in editor code.

## Options Considered

1. Direct editor-side engine logic.
2. Separate protocol implementations per mode.
3. OpenAPI-typed HTTP/SSE client with deployment-specific endpoints and credentials.
4. MCP only.

## Decision

Adopt option 3 for primary calls, with MCP exposing engine tools as a wrapper over the
same APIs. The engine SHALL remain the only source of findings and gate decisions.

| Mode | Connection |
|---|---|
| Local sidecar | Loopback HTTP/SSE to a workspace- or machine-local engine process/container |
| Model A server | mTLS 1.3 HTTPS with OIDC bearer authentication, allowlisted origin/workspace |
| Model B | Extension to client forward proxy over mTLS/OIDC; client proxy to stateless host |
| CI | Outbound GitHub/App/API calls or reusable workflow CLI; no inbound editor connection |

- Use the VS Code SecretStorage API for access tokens and never write credentials into settings.
- Use Workspace Trust before sending repository context to a non-local endpoint.
- Require the extension to verify engine mode and authority in responses.
- Stream progress by SSE and use run IDs for idempotent retrieval.
- MCP SHALL not bypass authentication, workspace trust, classifier, or egress controls.

## Consequences

- Positive: One typed protocol reduces drift.
- Positive: Model B retains data boundaries at the customer-controlled proxy.
- Negative: mTLS/OIDC discovery can complicate developer setup.
- Mitigation: Provide Docker Compose local setup and deployment-specific diagnostics.

