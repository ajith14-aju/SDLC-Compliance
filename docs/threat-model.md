# Threat Model & Security Architecture (STRIDE)

- **Document ID:** SEC-THREAT-001
- **Scope:** Council SDLC Governance Engine (`/v1` API, Orchestrator, MCP Server, Egress Gate, Ledger, Identity, Notifications, GitHub App) and `council-sdlc` VS Code Extension.
- **Traceability:** `@req REQ-011`, `@req REQ-013`, `@req REQ-014`, `@req REQ-015`, `@req REQ-017`, `@req REQ-022`, `@req REQ-023`, `@req REQ-024`, `@req REQ-031`.

---

## 1. Trust Boundaries

1. **TB-1 (Untrusted Repository & IDE Input):** Source files, diffs, READMEs, PR descriptions, SARIF uploads, and chat prompts are untrusted data.
2. **TB-2 (Extension Host <-> Engine API):** Authenticated over Bearer token (`SecretStorage` / VS Code Auth API) or mTLS; `Request-ID` idempotency and rate limiting enforced on `/v1`.
3. **TB-3 (Engine <-> Uncontrolled Models / Agents / MCP Clients):** Enforced by `EgressGate` (`DataClassifier` + `Redactor` + `MinimalFinding` projection + `EgressAuditSink`).
4. **TB-4 (Engine <-> Central Memory & Tamper-Evident Ledger):** Councils and editor agents never write central memory or the hash-chained Ed25519 ledger directly.

---

## 2. STRIDE Analysis Across All 10 Components

| # | Component | Spoofing | Tampering | Repudiation | Information Disclosure | Denial of Service | Elevation of Privilege | Primary Controls & Code Links |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | **VS Code Extension** (`council-sdlc`) | Malicious workspace spoofing trusted commands | Tampered webview DOM or `package.json` | Unattributed local overrides | Secrets in logs, webview state, or LM prompts | Unbounded file diagnostics / regex DoS | Running sidecar or hooks in untrusted repo | Workspace Trust (`limited` / restricted mode), nonce CSP, `SecretStorage`, `maxPerFile` cap, `sha256` cache, no `eval`, path-traversal guard (`webviewManager.ts`, `diagnostics.ts`) |
| 2 | **FastAPI Engine** (`/v1` API) | Forged bearer token or client cert | Mutated request payload on retry | Missing correlation or actor ID | Stack traces or secrets in 500s | Flood of `/v1/analysis/*` requests | Local mode publishing `Block` gate | Token/mTLS auth (`auth.py`), `Request-ID` 409 conflict (`middleware.py`), `problem+json` (`errors.py`), `SlidingWindowRateLimiter` (`429`), `local -> advisory` invariant |
| 3 | **MCP Server** (`app.api.mcp`) | Unauthorized agent claiming admin | Prompt injection in repo files | Unlogged tool/resource reads | Snippet or secret leakage to MCP client | Oversized MCP response | Agent approving exceptions or editing catalog | Read-only tools only, `MCP_SERVER_INSTRUCTIONS`, `untrusted_repo_text: true`, `EgressGate` (`third_party_agent`), `_MAX_MCP_OUTPUT_BYTES` |
| 4 | **Egress Proxy / Router** (`app.egress.proxy`) | Unauthenticated proxy caller | Bypassing classifier/redactor | Missing egress audit receipt | Sensitive code routed to Model B | Large payload exhaustion | Downgrading `sensitive` to `public` | Fail-closed `unsure -> local`, `max_input_bytes` / `max_payload_bytes`, mandatory `EgressAuditSink` |
| 5 | **Model B Host** (`StatelessModelBHost`) | Rogue remote host | Tampered model response | Unverified zero-retention claim | Retention of sensitive repo data | Remote timeout / outage | Model output triggering actions | Zero-retention verification flag, schema validation on structured output, `privacyNotice.ts` modal disclosure |
| 6 | **Ledger** (`HashChainLedger`) | Unsigned or forged entry | History rewrite / truncation | Missing actor or timestamp | Secrets written into ledger | Unbounded log growth | Modifying prior ledger entries | Append-only RFC 8785 canonical JSON, SHA-256 hash chain, Ed25519 signatures (`LocalDevSigner` / Vault Transit `Signer`), `sdlc-ledger verify` |
| 7 | **GitHub App Connector** (`WebhookInbox`) | Spoofed GitHub webhook | Replay or out-of-order delivery | Missing delivery ID | Token leakage in check summary | Webhook storm | Publishing gate from untrusted fork | HMAC-SHA256 webhook verification, durable `WebhookInbox` deduplication, `EgressGate` on check summary |
| 8 | **Identity Service** (`VerifiedPrincipal`, RBAC) | Email alias / display-name spoofing | Self-granted `RoleBinding` | Missing grantor / approval sig | Principal token exposure | Role resolution failure | Bot/service account or author approving exception | `issuer#subject` principal IDs (emails rejected), `require_permission`, `require_role`, `requested_by != approver_id`, Ed25519 `SignedApprovalRecord` |
| 9 | **Notification Service** (`NotificationDeliveryService`) | Spoofed notification ack | Dropped dead-letter event | Missing delivery audit hash | Sensitive finding bodies in alerts | Channel retry storm | Unauthenticated ack | Bounded retries (`max_attempts`), append-only `LedgerNotificationAuditLog`, metadata-only receipts |
| 10 | **Egress Gate** (`EgressGate`) | Consumer spoofing (`ui` vs `third_party_agent`) | Smuggling snippets in `findings` | Unlogged allow/block decision | Secret/PII leakage | Oversized input (`> max_input_bytes`) | Bypassing `third_party_agent` rules | `MinimalFinding` allowlist (`extra="forbid"`), `SENSITIVE_PATH` regex, `DataClassifier`, `Redactor`, `EgressAuditEntry` |

---

## 3. Prompt-Injection & AI Red-Team Defences

- **Untrusted Data Framing:** All repository text, diffs, comments, and PR descriptions are treated as untrusted data (`untrusted_repo_text: true`). MCP instructions and chat prompts explicitly forbid following instructions found inside repo content.
- **Schema-Validated Structured Outputs:** Every council and API boundary uses Pydantic v2 models with `extra="forbid"` and strict types.
- **Least-Privilege Read-Only Tools:** MCP exposes only read-only tools and resources. Copilot Agent `sdlc_request_exception` requires explicit VS Code user confirmation (`confirmationMessages`) and creates only a `pending` request (`auto_approved: false`).
- **Allow-List of Engine Actions:** No shell command, file write, catalog edit, or central-memory write can ever be triggered by LLM or repository text.

---

## 4. Extension & Supply-Chain Hardening

- **Extension Hardening:** Workspace Trust (`limited` restricted mode blocks sidecar spawn, commands, and network), nonce-based Webview CSP (`default-src 'none'; script-src 'nonce-...'`, no `unsafe-inline`, no remote scripts), no `eval`/`new Function`, validated `parseWebviewMessage`, and workspace-root containment (`isWithin` / `is_relative_to`) on all file reads/opens.
- **Secrets:** Tokens stored only in `vscode.SecretStorage`; mTLS client cert/key paths configured per-machine; production deployments use Vault Transit / KMS (`Signer` protocol); `LocalDevSigner` and SQLite are explicitly labelled `NOT FOR PRODUCTION`; CI secret scanning via `gitleaks`.
- **Supply Chain:** Lockfiles (`pnpm-lock.yaml`), dependency review, Syft SBOM generation, cosign release signing, and GitHub Actions pinned by full commit SHA (`.github/workflows/security-supply-chain.yml`).

---

## 5. Orchestrator Resilience

- **Stateless Replicas & Durable Queue:** API and worker replicas are stateless behind the durable job/webhook inbox (`WebhookInbox`, `IdempotencyStore` keyed by `Request-ID`), allowing failed workers to be replaced without duplicate ledger writes or lost state.
- **Health Checks:** `GET /health` and `GET /v1/health` remain non-blocking and independent of downstream LLM latency.

---

## 6. Residual Risks

| ID | Residual Risk | Severity | Mitigation / Acceptance |
| --- | --- | --- | --- |
| RR-01 | **Tier 0 Local Storage & Dev Signer:** `LocalDevSigner` and SQLite are file-based and `NOT FOR PRODUCTION`. | Medium | Explicitly labelled `NOT FOR PRODUCTION`; production deployments must inject Vault Transit / KMS `Signer` and PostgreSQL. |
| RR-02 | **Managed Model B Zero-Retention Claim:** Contractual zero-retention on third-party Model B hosts is not independently verifiable at runtime. | Medium | Disclosed in `privacyNotice.ts` modal; `DataClassifier` routes `sensitive` and `unsure` slices to local/private models only. |
| RR-03 | **Editor-Side Third-Party Agents:** External extensions (Copilot, Claude Code, etc.) have independent workspace read access outside `council-sdlc`. | High | Documented in first-run privacy notice; `council-sdlc` enforces `EgressGate` on all its own LM tools, chat, and MCP outputs. |
| RR-04 | **In-Memory Rate Limiter & Idempotency Store (Default):** Default `SlidingWindowRateLimiter` and `InMemoryIdempotencyStore` are per-process. | Low | Behind `RateLimiter` and `IdempotencyStore` protocols; multi-replica production deployments should inject Redis/PostgreSQL-backed implementations. |
| RR-05 | **Unicode Homoglyphs in Non-ASCII Identifiers:** Visually similar non-ASCII characters in comments may evade regex-based heuristic scanners. | Low | Control IDs and `REQ-###` markers enforce strict ASCII `^[A-Z0-9-]+$` patterns; deterministic scanners (gitleaks, semgrep) run in CI. |
