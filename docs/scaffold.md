# Monorepo Scaffold

**@design DES-07**

## Dependency Rules

- `app/api` imports orchestrator, identity, evidence, and connector interfaces.
- `app/orchestrator` imports catalog, policy, scanners, councils, evidence, and ledger
  interfaces. It does not import concrete council memory writers.
- Councils import models and gateway interfaces only. Councils cannot import
  `app.memory.central_update_agent`, stores, ledger writers, or policy mutation code.
- Central memory writes occur only through `memory.validated_write` and
  `memory.central_update_agent`.
- The engine ledger is append-only. No package may mutate prior ledger entries.
- `identity` and `egress` are trust-boundary services; they may not be bypassed by
  API, extension, or council code.
- Connectors depend on interfaces and external SDKs; domain modules depend on
  connector abstractions, not provider implementations.
- The extension renders engine output and forwards context. It does not calculate
  authority, merge gates, or approval decisions.
- Catalogs and policies are data/configuration, not Python or TypeScript modules.

## Scaffold Modules

The monorepo uses importable placeholder modules. TODO markers identify the first
implementation slices and link to REQ IDs.

## Directory and File Responsibilities

| Path | Responsibility |
|---|---|
| `extension/src/chat/` | Chat participant forwarding and chat-header authority rendering |
| `extension/src/tools/` | VS Code Language Model Tools wrappers |
| `extension/src/mcp/` | MCP server adapter for engine tools |
| `extension/src/diagnostics/` | DiagnosticCollection, sources, CodeActions and CodeLens rendering |
| `extension/src/views/` | Go/No-Go, traceability and exception Webviews |
| `extension/src/client/` | Generated OpenAPI/SSE client and transport adapters |
| `extension/src/gates/` | UI authority-label and unknown-authority guards |
| `extension/test/` | Extension unit and contract tests |
| `engine/app/api/` | FastAPI routers for health, gate, reports, exceptions, hooks and MCP |
| `engine/app/orchestrator/` | Routing, policy severity, budgets, limits and escalation |
| `engine/app/councils/` | Graph strategies and report-only specialist council packages |
| `engine/app/memory/` | Blackboard, version events, validated write and central commit agent |
| `engine/app/ledger/` | Hash chain, signing, anchoring and WORM ledger interfaces |
| `engine/app/catalog/` | Control YAML loader, schema and Pydantic models |
| `engine/app/scanners/` | SARIF parsing, dedupe and control mapping |
| `engine/app/llm/` | Model gateway, classifier, redaction and judge |
| `engine/app/connectors/` | GitHub plus GitLab/Jenkins/Azure DevOps adapter interfaces |
| `engine/app/traceability/` | Matrix and graph query implementations |
| `engine/app/evidence/` | Evidence bundles and assertion support |
| `engine/app/identity/` | Principals, roles, resolution and signed approvals |
| `engine/app/notify/` | Notification channels, routing and delivery logs |
| `engine/app/egress/` | Third-party agent/tool payload classification and redaction |
| `engine/tests/` | Engine unit, contract and integration tests |
| `catalog/controls/` | Versioned machine-readable control definitions |
| `catalog/schema/` | JSON Schema for control definitions |
| `catalog/frameworks/` | SOC2, ASVS, SSDF and custom framework mappings |
| `policies/rego/` | OPA/Rego gate policies |
| `policies/tests/` | Rego policy tests |
| `connectors/github-actions/` | Customer-side reusable workflow scanner gate |
| `evals/seeded/` | Seeded bad PR and requirements fixtures |
| `evals/promptfoo.yaml` | Prompt/council evaluation configuration |
| `infra/docker-compose.yml` | Offline Tier 0 dev stack |
| `infra/helm/` | Production deployment chart skeleton |
| `infra/vault/` | Vault signing-key integration configuration |
| `infra/minio/` | Ledger object-lock adapter configuration |
