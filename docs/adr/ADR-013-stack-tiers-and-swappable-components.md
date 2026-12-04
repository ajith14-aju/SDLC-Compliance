# ADR-013: Stack Tiers and Component Interfaces

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Engineering, Platform
- Technical Story: Walking Skeleton, REQ-012

## Context

The full production stack is too large for a first implementation. Every Tier 1/2 component
must be replaceable without caller changes.

## Options Considered

1. Implement production components directly.
2. Start with local implementations and replace each later.
3. Implement vendor-independent adapters with Tier 0 implementations first.

## Decision

Adopt option 3.

| Component | Tier 0 Skeleton/MVP | Tier 1 Expand | Tier 2 Production |
|---|---|---|---|
| Store | SQLite, NOT FOR PRODUCTION | PostgreSQL 16, migrations | HA PostgreSQL, pgvector, backups/restore |
| Queue | In-process queue | Redis + Arq | Scaled Arq, retry/dead-letter/metrics |
| Policy | Pinned OPA/Rego adapter | OPA/Rego bundles | Signed OPA bundles and rollback |
| Scanner | gitleaks, Semgrep, Trivy fixtures/adapters | Sonar CE, CodeQL, ZAP, Nuclei | Same with pinned/licensed coverage |
| Signer | LocalDevSigner, NOT FOR PRODUCTION | Vault Transit | Cloud KMS/HSM, key rotation |
| Ledger | Append-only JSONL, weak local timestamps | MinIO/S3 Object Lock, JCS/SHA-256/Ed25519 | S3 compliance mode, restore, timestamp anchoring |
| Anchoring | Local timestamp log | RFC 3161 or approved Rekor pilot | RFC 3161 plus Rekor/enterprise policy |
| LLM | FakeLLM tests + Ollama | LiteLLM + local/private models | LiteLLM/vLLM plus licensed controlled providers |
| Redaction | gitleaks only or fixture Presidio | Presidio + gitleaks | Forward proxy, policy, redaction, and audit |
| Identity | GitHub OAuth/test provider | OIDC enterprise IdP | SSO/SCIM role sync |
| Observability | Structured logs/metrics | OpenTelemetry + Prometheus | Langfuse, Prometheus, Grafana, retention |
| Transport | Loopback HTTP or TLS | mTLS 1.3 | mTLS with managed certificates and HSM/KMS |
| Deployment | Local process/Docker Compose | Docker Compose/containers | Helm/Kubernetes |

Required interfaces:

- `Store`
- `Queue`
- `Policy`
- `Scanner`
- `Signer`
- `LedgerSink`
- `ModelGateway`
- `RedactionGateway`
- `IdentityProvider`
- `NotificationChannel`
- `AnchorProvider`

Tier 1/2 adapters SHALL pass the same contract and parity tests as Tier 0.

## Consequences

- Positive: A walking skeleton can use low-infrastructure implementations.
- Positive: Production replacements do not require engine/council logic rewrites.
- Negative: Interface maintenance adds code.
- Mitigation: Keep interfaces small and test swapped implementations with shared fixtures.

