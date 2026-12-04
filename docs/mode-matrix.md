# Mode Matrix and Authority

**@design DES-09**

This matrix is normative for engine runs and VS Code surfaces. It implements
REQ-017 and the authority decision in [ADR-009](adr/ADR-009-mode-matrix-authority.md).

## Rules R1-R6

| Rule | Normative requirement | Gap fixed |
|---|---|---|
| R1 | Modes 2, 3, and 4 may publish authoritative decisions. Mode 1 is advisory only. | Local engine identity cannot be promoted to authority. |
| R2 | CI/server owns the authoritative ledger entry and run evidence. A local run never supplies gate evidence. | Prevented ledger ambiguity and local evidence citation. |
| R3 | Mode 2 is the MVP because it needs no inbound endpoint. Modes 3/4 require reachable server integrations. | Webhook reachability is explicit. |
| R4 | All modes use one engine/policy contract; mode selects adapters and storage. | No mode-specific policy fork. |
| R5 | An authoritative result reconciles with a differing local result and wins. | Reconciliation and UI wording are prescribed. |
| R6 | Fail behavior is per gate and per mode. Fail-open only for policy-defined Warn/Info/advisory outcomes. | Availability errors do not silently downgrade security/release gates. |

## Four-Mode Matrix

| Mode | Run location | Reachability | Authority | Ledger owner | Result storage | Models | Merge effect |
|---|---|---|---|---|---|---|---|
| 1 - Local sidecar | Developer machine, loopback/child process/container | VS Code extension only | `ADVISORY - NOT THE GATE` | None; local process only | Local workspace/process, NOT an authoritative ledger | Local/private by default; third-party only for approved public/internal slices after egress | Cannot block |
| 2 - CI runner | GitHub Actions reusable workflow/engine container | GitHub Actions outbound only; no inbound network | `AUTHORITATIVE - CI GATE` | CI/job-owned server or customer store | CI artifacts plus authoritative ledger/evidence store | Local/private; controlled third-party under policy | Required status check blocks merge |
| 3 - Server/Model A | Customer company server | Extension/CI via HTTPS; GitHub App webhooks and Checks API require inbound reachability | `AUTHORITATIVE - SERVER GATE` | Company server/ledger | Company server, ledger, export/WORM store | Local/private; controlled third-party for approved slices | Server-published required check blocks merge |
| 4 - Managed/Model B | Client server + forward proxy; hosted host runs councils | Extension/CI to client boundary; proxy routes approved payload to host | `AUTHORITATIVE - SERVER GATE` | Client company server/ledger | Client ledger/evidence store; host retains no result or payload | Classifier/redactor gates provider traffic; only approved zero-retention providers | Client-published required check blocks merge |

Tier 0 local SQLite, JSONL ledger, and `LocalDevSigner` implementations are
**NOT FOR PRODUCTION** wherever they are shown or configured.

## Hard-Coded Secret Scenario

The same scenario is used in every sequence: a pull request adds a secret literal,
the deterministic secret scanner detects it, and the merge gate applies the security
policy.

### Mode 1: Local sidecar

```mermaid
sequenceDiagram
  actor Developer
  participant VSCode as VS Code + extension
  participant Sidecar as Local sidecar engine
  participant SecretScan as gitleaks
  participant LocalStore as Local result store
  participant GitHub as GitHub PR

  Developer->>VSCode: Edit/save PR source
  VSCode->>Sidecar: Send workspace slice
  Sidecar->>SecretScan: Run deterministic secret scan
  SecretScan-->>Sidecar: Finding + file/line/evidence_ref
  Sidecar->>LocalStore: Store advisory run only
  Sidecar-->>VSCode: mode=1, authority=advisory, run_id
  VSCode-->>Developer: "ADVISORY - NOT THE GATE"
  Note over VSCode,GitHub: Developer can open PR; no local result is sent to GitHub as a gate
```

### Mode 2: CI runner (MVP)

```mermaid
sequenceDiagram
  actor Author
  participant GitHub as GitHub PR
  participant Actions as GitHub Actions
  participant Engine as CI engine container
  participant Scan as gitleaks
  participant Ledger as Authoritative ledger
  participant Branch as Required status check

  Author->>GitHub: Open or update pull request
  GitHub-->>Actions: Trigger reusable workflow
  Actions->>Engine: Checkout PR and start signed run
  Engine->>Scan: Run pinned deterministic scan
  Scan-->>Engine: Secret finding + evidence
  Engine->>Ledger: Append signed result and evidence
  Engine->>Branch: Publish "AUTHORITATIVE - CI GATE" / Block
  Branch-->>GitHub: Required check failed
  GitHub-->>Author: Merge blocked
  GitHub-->>Actions: Status visible to authorized viewers
```

### Mode 3: Server/Model A

```mermaid
sequenceDiagram
  actor Author
  participant GitHub as GitHub PR
  participant App as GitHub App webhook
  participant Server as Company Model A engine
  participant Scan as gitleaks
  participant Ledger as Company authoritative ledger

  Author->>GitHub: Open or update pull request
  GitHub->>App: Send signed pull_request webhook
  App->>Server: Verify install and forward event
  Server->>Scan: Run deterministic secret scan
  Scan-->>Server: Secret finding + evidence
  Server->>Ledger: Append signed authoritative run
  Server->>GitHub: Publish failed required Check
  GitHub-->>Author: "AUTHORITATIVE - SERVER GATE"; merge blocked
  GitHub-->>App: Delivery status
```

### Mode 4: Managed/Model B

```mermaid
sequenceDiagram
  actor Author
  participant GitHub as GitHub PR
  participant Proxy as Customer forward proxy
  participant Client as Client company server/engine
  participant Host as Stateless hosted Model B
  participant Scan as gitleaks
  participant Ledger as Client authoritative ledger

  Author->>GitHub: Open or update pull request
  GitHub->>Proxy: Webhook or CI/API event
  Proxy->>Client: Authenticated event
  Client->>Scan: Run deterministic secret scan
  Scan-->>Client: Secret finding + evidence
  Client->>Proxy: Redacted council payload (if council required)
  Proxy->>Host: Egress-approved, redacted request
  Host-->>Proxy: Validated council report
  Proxy-->>Client: Council report
  Client->>Ledger: Append signed authoritative decision
  Client->>GitHub: Publish failed required Check
  GitHub-->>Author: "AUTHORITATIVE - SERVER GATE"; merge blocked
  Host-->>Proxy: Discard host memory and response state
```

## MVP Decision: Mode 2 versus Mode 3

| Choice | Inbound network | Secrets/identity | GitHub permissions | MVP assessment |
|---|---|---|---|---|
| Mode 2: reusable workflow | None | GitHub Actions OIDC preferred; repository/environment secrets only for approved integrations; no inbound private key | `checks: write` or commit-status permission, contents read, pull-request read; least privilege | **MVP choice**: simplest operation, client-controlled execution, no public endpoint, branch protection uses required check |
| Mode 3: GitHub App webhooks | Reachable HTTPS endpoint, signed webhook verification, egress/ingress controls | App private key/secret through KMS or encrypted secret store; webhook secret; OIDC for users | App installation, contents read, checks write, pull requests read/write only if comments are required | Enterprise target: faster event-driven UX, but adds endpoint reliability, key custody, webhook replay, and network administration |

Mode 2 wins MVP because merge enforcement is native to branch protection and no server
endpoint is required. It may call an optional Mode 3 server for asynchronous work, but
the required status result remains owned by the CI engine.

## Authority Labels

Authority labels are exact UI strings.

| Label | Meaning |
|---|---|
| `ADVISORY - NOT THE GATE` | Mode 1/editor result; never merge evidence |
| `AUTHORITATIVE - CI GATE` | Mode 2 decision from a CI-owned run |
| `AUTHORITATIVE - SERVER GATE` | Mode 3/4 decision from a verified server-client run |
| `AUTHORITY UNKNOWN - NO DECISION` | Missing, stale, invalid, unverifiable, or signature-invalid authoritative state |
| `NOT FOR PRODUCTION` | Tier 0-only component or implementation |

Required placement:

| Surface | Required label and data |
|---|---|
| VS Code status bar | Exact authority label plus mode; show run state and run ID |
| Chat header | Exact authority label, mode, run ID, and authoritative report link if present |
| Diagnostics source | Exact authority label; source field MUST say `authority=...`, mode, run ID, and evidence reference |
| PR comment | Only authoritative labels may appear. Include run ID, evidence summary, and the required-check result. Never use an advisory comment as gate evidence |
| Go / No-Go report | Exact authority label, mode, run ID, evidence references, effective approvals/exceptions, gate outcome, and failure state |

No result may combine a finding with a missing/unknown authority label.

## Gate Failure Behavior

| Mode/gate | Failure behavior | Break-glass |
|---|---|---|
| Mode 1 / any local check | Fail open for merge by invariant. Mark `inconclusive`, show a visible warning and `ADVISORY - NOT THE GATE` | Not applicable; no local gate or ledger entry |
| Mode 2 / Release or security gate | Fail closed: required check is failed or blocked if policy, evidence, scanner, signer, or ledger verification is unavailable | Separate privileged human action: reason, expiry, approver principal, non-author, signed event, and a new policy result; never silently rewrite history |
| Mode 2 / Warn or Info gate | Fail open only when policy explicitly assigns Warn/Info and the required status remains passing or a separate warning status | Policy-defined exception; no merge bypass |
| Mode 3 / Release or security gate | Fail closed: absent, stale, invalid, or unverifiable server result publishes or preserves a blocked required check | Signed server break-glass event and GitHub override with independent approver |
| Mode 3 / Warn or Info gate | Policy outcome only; it does not become an enforcement gate | Policy-defined exception |
| Mode 4 / Release or security gate | Fail closed at the client boundary if proxy, host, evidence, ledger, or signature is unavailable | Signed client break-glass event plus independent approver; hosted host outage cannot grant Go |
| Mode 4 / Warn or Info gate | Policy outcome only; proxy/provider outage must not be represented as a successful check | Policy-defined exception |

## Model and Editor Privacy Boundary

The egress gate classifies repository labels, paths, secrets, and PII before any model
request. Sensitive or unsure data remains on local/private models. Third-party traffic
requires configured zero-retention terms, uses a minimal finding projection by default,
and is redacted, size-limited, and recorded as content-free audit metadata. Source
snippets require both policy enablement and explicit workspace opt-in.

The Model B zero-retention statement is a provider/host claim until independently
audited. It covers only the managed host under review; it does not cover VS Code
language models, Copilot, Claude Code, MCP clients, PR systems, or other agents outside
that host's boundary. The Model B forward proxy slices and redacts locally and uses
TLS 1.3 mutual TLS. Host outputs are validated before the client commits them.

The authenticated egress API must be mounted by the deployment with its authentication
dependency; extension chat, tool, and MCP adapters must not forward raw engine output
when the engine gate denies or is unavailable. Tier 0 fake, in-memory, SQLite, and local
signing implementations remain **NOT FOR PRODUCTION**.

Retries use the same run ID or idempotency key. A retry MUST NOT append duplicate
findings or ledger entries.

## Advisory/Authoritative Reconciliation (R5)

1. The local run has the key `mode=1`, `authority=advisory`, run ID, and evidence.
2. The authoritative run is identified by a separate CI/server run ID and verified
   signature plus evidence.
3. Merge or report behavior uses only the authoritative run.
4. If both contain the same control/finding fingerprint, the UI records
   `MATCHED` or `DIFFERENT`.
5. If they differ, show:
   `AUTHORITATIVE RESULT WINS — Local finding differs from authoritative run <run_id>.`
6. Keep the local result in local UI history. Do not add it to the authoritative ledger.
7. Never synthesize or imply a local override, approval, or authoritative check.

## UI Mistake and Guard Matrix

| How a user could mistake the result | Guard |
|---|---|
| Status bar looks like Copilot status rather than gate authority | Fixed, persistent exact authority label plus mode/run ID |
| Chat says "blocked" while only local analysis ran | Chat header and chat response must include exact advisory label; no merge-status claim |
| Diagnostic red squiggle resembles an enforced problem | Diagnostics source includes mode/authority/run ID; advisory diagnostics cannot create Quick Fixes that claim to fix gate state |
| PR comment is mistaken for official gate evidence | Only CI/server label allowed; comment includes verified run ID and required-check URL |
| PR comment from a bot looks identical to editor/chat output | Signed-source metadata and `AUTHORITATIVE - CI/SERVER GATE` label |
| Code Action removes the finding and appears to clear the check | It closes only the local diagnostic; it cannot set or clear gate status |
| CodeLens displays "Go" or "No-Go" locally | CodeLens must show `ADVISORY - NOT THE GATE` and link to the authoritative status |
| Hover hides or omits authority | Hover repeats authority label and evidence reference |
| Problems panel strips source metadata | Diagnostics source remains visible and machine/authority fields are visible in details |
| Notification says "fixed" or "passed" | Notifications carry run ID and authority; local notifications add `LOCAL PREVIEW` |
| Chat tool/MCP result looks engine-authoritative | Tool envelope requires mode/authority/run ID; client rejects missing authority and renders `AUTHORITY UNKNOWN - NO DECISION` |
| Old local or stale server result is presented as current | UI shows timestamps; stale verification produces `AUTHORITY UNKNOWN - NO DECISION` |
| A page refresh or extension restart loses the authoritative result | Fetch run by run ID and required status; unresolved state fails closed at gate |
| Local pass is treated as evidence that a secret is absent | Never publish PASS for absence unless an authoritative run is linked |
| An exception or break-glass resembles ordinary dismissal | Require reason, expiry, approver principal, author separation, signed event, and visible banner |
| Mode 4 provider output looks as if the host decided the gate | Display only client-engine run/signature as authoritative; host report is marked advisory council evidence |
| Tier 0 SQLite/demo signer is assumed to be production | Persistent `NOT FOR PRODUCTION` label in UI, configuration, docs, and logs |

## Model B Deployment Mapping

Model B remains mode 4. The mapping is:

- Client company server: engine execution and authoritative gate/ledger boundary.
- Customer forward proxy: authentication, policy enforcement, classification/redaction,
  provider allowlisting, audit, and failure severability.
- Stateless hosted host: council/model compute only; no central ledger, evidence
  authority, or retention.
- The extension/CI/PR integration is not given a hosted-host identity as authority.

The forward proxy is not mode 3 and the hosted host is not mode 2 or 3. Its only
correct authority label is `AUTHORITATIVE - SERVER GATE` when the client server has
verified and signed a mode 4 run.
