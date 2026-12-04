# ADR-015: Deployment and Packaging

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Platform, SRE
- Technical Story: REQ-022

## Context

The product must support local development, Model A self-hosting, and Model B controlled
management. Tier 0 and Tier 2 use different scaling and operations.

## Options Considered

1. Docker Compose only.
2. Kubernetes/Helm only.
3. Docker Compose for local/small Model A and Helm for production.
4. Separate source trees per deployment mode.

## Decision

Adopt option 3 and one codebase/configuration model.

- Tier 0/1: Docker Compose for local sidecar and small server deployments.
- Tier 2: Helm on Kubernetes for server/Model A deployments.
- CI: reusable workflow/container or CLI with no inbound network.
- Package SBOM and container signatures with Syft and cosign.
- Define liveness, readiness, startup, backup, restore, and upgrade behavior.
- Keep signed OPA bundles, scanner adapters, model gateway configuration, and database
  migrations versioned.

Do not fork code for Model A/B or CI modes. Use deployment adapters and configuration.

## Consequences

- Positive: Small deployments remain accessible while production scales.
- Positive: Release evidence can include container digest and SBOM.
- Negative: Compose and Helm require parity tests and separate upgrade procedures.
- Mitigation: Shared engine image and contract tests across deployment targets.

