# Architecture Decision Summary

## Decision Summary

| Area | Decision | Rationale | Key constraint |
|---|---|---|---|
| VS Code extension | TypeScript, esbuild, strict diagnostics/views, MCP/tools; chat participant compatibility-only | MCP/tools are reusable and editor-native; chat participants are deprecated for new Copilot integrations | Minimum editor baseline: VS Code 1.101.0; verify APIs in Stable |
| Engine | Python 3.12, FastAPI/Pydantic v2, LangGraph, LiteLLM, OPA/Rego | Matches schema, graph, gateway, and policy requirements | Deterministic checks run first; validate all LLM/council output |
| Store | SQLite Tier 0; PostgreSQL 16 + pgvector Tier 1/2 | Local speed plus production isolation and similarity | Label SQLite NOT FOR PRODUCTION |
| Queue/policy | In-process Tier 0; Redis/Arq and OPA Rego Tier 1/2 | Preserves interfaces and adds scale/testable policy | Signed bundles and idempotency at Tier 2 |
| Integrity | JCS/SHA-256/Ed25519; signed append-only ledger; WORM and anchor | Supports independent verification and immutability | No history mutation; key custody at Vault/KMS/HSM |
| Scanners | Adapter interface; native SARIF or controlled adapter conversion | Accommodates Sonar CE and ZAP while preserving provenance | Pin versions/images/rules and retain raw output |
| Sonar CE | Adapter from issue API/raw JSON to project SARIF 2.1.0 | Do not claim native SARIF export in CE | Branch/Pull Request limitations may require a licensed edition |
| ZAP | Pinned ZAP + Report Generation add-on SARIF template | Native DAST report is available with an explicit addon/pin | Verify location/evidence mapping in integration tests |
| Privacy | Presidio + gitleaks + forward proxy + mandatory classifier | Prevents uncontrolled model/agent data egress | Sensitive/uncertain data stays local/private |
| Observability | Structured logs; OpenTelemetry/Prometheus; Langfuse in approved Tier 2 | Measures latency/cost without storing payloads | Never send raw prompts/source/secrets by default |
| Deployment | Docker Compose then Helm; CI runner/container | Matches local/MVP and production scaling | One codebase; no mode-specific fork |
| Identity | OIDC issuer+subject principal ID; independent approver | Enforces verified identity and separation of duties | Never use email/display name as authorization key |

## Engine Reachability

| Mode | Extension-to-engine path | Authority |
|---|---|---|
| Local sidecar | Loopback HTTP/SSE | Advisory; never writes authoritative ledger |
| Model A | mTLS 1.3 HTTPS/OIDC to company server | Authoritative CI/server |
| Model B | mTLS/OIDC extension -> customer forward proxy -> stateless host | Authoritative client-side; host retains no payload |
| CI | Engine is run inside CI; extension is not required | Authoritative check/status |

## LLM Routing

| Data class | Local sidecar/CI/Server | VS Code language model |
|---|---|---|
| Public/explicitly approved internal | LiteLLM/private or controlled provider under policy | Allowed for redacted UI/chat slices if workspace policy permits |
| Sensitive or uncertain | Local/private model only | Disallowed |
| Evidence/ledger/source | No direct provider send unless classified and approved | Disallowed by default |

## Tier Definition

Tier 0 is a complete walking skeleton with local substitutes. It is never production.
Every Tier 0 implementation is replaced behind an interface in Tier 1/2. SQLite,
`LocalDevSigner`, JSONL ledger, weak local anchoring, in-process queue, FakeLLM, and
test identity providers are explicitly `NOT FOR PRODUCTION`.

## Licensing and Compliance Cautions

- CodeQL private-repository use requires the applicable GitHub Advanced Security entitlement.
- SonarQube Community Edition does not meet all branch/pull-request and commercial feature
  expectations; verify edition behavior before an authoritative gate.
- Semgrep community/Pro/private rules have different rights; approve and inventory rule licenses
  and do not redistribute restricted rules.
- ZAP and Sonar versions, add-ons, containers, scanners, rule packs, and output templates are
  pinned and versioned before evidence is produced.

