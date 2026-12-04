# Production Architecture

**@design DES-07**

This document defines the production architecture for the Council SDLC Governance
System. It implements the repository ADRs, [mode matrix](mode-matrix.md), and
[identity design](identity.md).

## 1. Architectural Principles

- AI is advisory; only verified policy and deterministic evidence create a gate result.
- Only Mode 2 CI runner, Mode 3 server, and Mode 4 client-side server runs may publish
  authoritative Blocking results.
- Councils submit reports; they never write central memory.
- Repository text, PR text, diffs, tool output, web content, and host responses are
  untrusted input.
- Deterministic checks and policy evaluation execute before council reasoning.
- Every finding requires provenance: file, line, control ID, tool, and evidence reference.
- The VS Code extension renders and forwards; the engine decides.
- Sensitive or uncertain data is processed only through local/private models.
- Uncontrolled third-party traffic passes classification and redaction.
- Tier 0 SQLite, JSONL ledger, `LocalDevSigner`, and local queue implementations are
  **NOT FOR PRODUCTION**.

## 2. High-Level Architecture

```mermaid
flowchart LR
  subgraph DEV["Developer and editor trust boundary"]
    EXT["VS Code extension"]
    LM["Third-party or VS Code language model"]
    LOCAL["Mode 1 local sidecar"]
  end

  subgraph CI["Customer CI trust boundary"]
    GH["GitHub Actions"]
    CIENG["Mode 2 CI engine"]
  end

  subgraph CLIENT["Customer network trust boundary"]
    API["FastAPI authority API"]
    ORCH["Deterministic orchestrator"]
    POLICY["OPA/Rego policy"]
    PROXY["Model B forward proxy"]
    EGRESS["Classifier + redactor"]
    BB["Central blackboard"]
    LEDGER["Signed hash-chain ledger"]
    CATS["Control catalog"]
    CONNECT["GitHub / scanner / notification connectors"]
  end

  subgraph MODELS["Model trust boundary"]
    HOST["Stateless Model B hosted host"]
    LOCALM["Local/private LLM"]
    EXTLLM["Controlled third-party LLM"]
  end

  subgraph CJC["Council trust boundary"]
    REQ["Requirements council"]
    DESIGN["Design council"]
    DEV["Development council"]
    TEST["Testing council"]
    SEC["Security council"]
    CICD["CI/CD council"]
    REL["Release council"]
    AUD["Audit council"]
  end

  EXT -->|"Typed API / SSE / MCP"| LOCAL
  LOCAL -->|"Advisory only"| ORCH
  GH --> CIENG
  CIENG -->|"Authoritative run"| API
  EXT -->|"OIDC/mTLS"| API
  API --> ORCH
  ORCH --> POLICY
  ORCH --> CATS
  ORCH -->|"Validated council jobs"| CJC
  CJC -->|"Validated report"| ORCH
  ORCH -->|"Validated-write protocol"| BB
  ORCH --> LEDGER
  ORCH --> CONNECT
  ORCH --> EGRESS
  EGRESS --> PROXY
  PROXY --> HOST
  HOST --> PROXY
  PROXY --> EGRESS
  EGRESS --> LOCALM
  EGRESS --> EXTLLM
  LM -->|"Egress-gated tool calls"| EXT
  CONNECT -->|"Status / comments"| GH
```

The system uses two operational layers:

1. **Rule-based orchestration layer**: routes work, runs deterministic checks, loads
   policy and controls, assembles evidence, and makes or publishes the gate decision.
2. **Specialist council layer**: Requirements, Design, Development, Testing, Security,
   CI/CD, Release, and Audit graphs analyze validated inputs and submit structured reports.

The central blackboard stores versioned council and orchestrator state. It is not a
direct message bus for councils and is not written directly by a council.

## 3. Component Diagram

```mermaid
flowchart TB
  subgraph EXT["VS Code extension"]
    CHAT["Chat participant"]
    TOOLS["LM tools / MCP tools"]
    DIAG["Diagnostics + CodeActions"]
    CLL["CodeLens"]
    VIEW["Go/No-Go / traceability views"]
    ID["OIDC / VS Code authentication"]
    ECLIENT["Typed OpenAPI/SSE client"]
  end

  subgraph ENG["Python engine"]
    API["FastAPI API"]
    RUN["Run and job coordinator"]
    ROUTE["Deterministic route table"]
    ORCH["Orchestrator"]
    POL["OPA / policy interface"]
    GRAPH["LangGraph council runtime"]
    VALID["Pydantic/JSON Schema validator"]
    STORE["Repository/store interface"]
    BB["Blackboard version service"]
    EVID["Evidence bundle service"]
    LEDGER["Ledger signer interface"]
    IDENG["Identity/role service"]
    EXCEPT["Exception/approval service"]
    EGRESS["Egress/classifier/redactor"]
    MODEL["LiteLLM model gateway"]
    NOTIFY["Notification service"]
  end

  subgraph ADAPT["Adapters and infrastructure"]
    GH["GitHub connector"]
    SCAN["Scanner/SARIF adapters"]
    QUEUE["In-process/Redis queue"]
    DB["SQLite/PostgreSQL store"]
    SIGN["LocalDevSigner/Vault/KMS"]
  end

  CHAT --> TOOLS
  TOOLS --> ECLIENT
  DIAG --> ECLIENT
  CLL --> ECLIENT
  VIEW --> ECLIENT
  ID --> ECLIENT
  ECLIENT --> API
  API --> RUN
  RUN --> ORCH
  ORCH --> ROUTE
  ROUTE --> GRAPH
  GRAPH --> VALID
  VALID --> ORCH
  ORCH --> POL
  ORCH --> BB
  ORCH --> EVID
  ORCH --> EXCEPT
  ORCH --> LEDGER
  ORCH --> NOTIFY
  ORCH --> EGRESS
  EGRESS --> MODEL
  BB --> STORE
  LEDGER --> SIGN
  RUN --> QUEUE
  STORE --> DB
  ORCH --> GH
  ORCH --> SCAN
  IDENG --> API
  EXCEPT --> IDENG
```

## 4. Sequence Diagrams

### 4a. Developer Saves a File

```mermaid
sequenceDiagram
  actor Developer
  participant VSCode as VS Code
  participant Ext as Extension
  participant Local as Mode 1 sidecar
  participant Policy as Deterministic checks
  participant Model as Local/private model

  Developer->>VSCode: Save file
  VSCode->>Ext: On-save context + workspace trust state
  Ext->>Local: Start or retrieve advisory run
  Local->>Policy: Scanner, SARIF, policy, and traceability checks
  Policy-->>Local: Verified finding or pass
  alt Ambiguity requires reasoning
    Local->>Model: Classified slice only
    Model-->>Local: Advisory council report
  end
  Local->>Local: Validate report and evidence
  Local-->>Ext: mode=1, authority=advisory, run_id, findings
  Ext-->>VSCode: Diagnostics, CodeActions, CodeLens
  Note over Ext,VSCode: Label every result "ADVISORY - NOT THE GATE"
```

### 4b. Pull Request Opened

```mermaid
sequenceDiagram
  actor Author
  participant GitHub
  participant Entry as CI or webhook entry
  participant Engine
  participant Orchestrator
  participant Councils
  participant Blackboard
  participant Ledger
  participant Checks as GitHub Checks API

  Author->>GitHub: Open/update PR
  GitHub->>Entry: Webhook or workflow event
  Entry->>Engine: Idempotent PR run request
  Engine->>Orchestrator: Verify principal, mode, and inputs
  Orchestrator->>Orchestrator: Deterministic scan and policy first
  Orchestrator->>Councils: Dispatch specialist work
  Councils-->>Orchestrator: Schema-valid council reports
  Orchestrator->>Blackboard: Validated reports and versions
  Orchestrator->>Ledger: Append authoritative evidence/run
  Orchestrator->>Checks: Publish Pass, Warn, or Block
  Checks-->>GitHub: Required check result
  GitHub-->>Author: Merge allowed or blocked
```

### 4c. Council Writes Central Memory

```mermaid
sequenceDiagram
  participant Council
  participant Validation as Report validator
  participant Orchestrator
  participant Commit as Validated-write service
  participant Store as Central store
  participant Ledger

  Council->>Council: Produce typed CouncilReport
  Council->>Validation: Submit report
  Validation->>Validation: Pydantic/JSON Schema, provenance, evidence
  alt Invalid or unverifiable
    Validation-->>Orchestrator: Reject report
    Orchestrator-->>Council: No commit
  else Valid
    Validation-->>Orchestrator: Accepted report
    Orchestrator->>Commit: Request versioned write
    Commit->>Commit: CAS/base version and policy check
    Commit->>Store: Append blackboard version
    Store-->>Commit: Sequence and version
    Commit->>Ledger: Append write/evidence reference
    Commit-->>Orchestrator: Committed version
  end
```

### 4d. Override to Go/No-Go

```mermaid
sequenceDiagram
  actor Author
  actor Approver
  participant Ext as Engine UI/API
  participant Identity
  participant Approval as Approval service
  participant Ledger
  participant Policy
  participant Report as Go/No-Go report

  Author->>Ext: Request override + reason + scope + expiry
  Ext->>Identity: Resolve requester principal
  Ext->>Policy: Validate requested exception payload
  Approver->>Ext: Sign in and review exact payload
  Ext->>Identity: Resolve approver principal
  Identity-->>Approval: issuer+subject + human role
  Approval->>Approval: author != approver and no alias match
  alt Denied
    Approval-->>Report: No exception; No-Go preserved
  else Approved
    Approval->>Ledger: Hash, engine-sign, append approval
    Ledger-->>Approval: Ledger sequence
    Approval->>Policy: Re-evaluate with effective exception
    Policy-->>Report: Signed Go/No-Go with authority
  end
```

### 4e. Model B Round Trip

```mermaid
sequenceDiagram
  participant Engine as Client engine
  participant Class as Classifier/redactor
  participant Proxy as Customer forward proxy
  participant Host as Stateless hosted host
  participant Validator as Client response validator
  participant Ledger

  Engine->>Class: Unclassified council payload
  Class->>Class: Classification and secret/PII redaction
  alt Sensitive or uncertain
    Class-->>Engine: Reject third-party egress
  else Approved
    Class->>Proxy: Minimal redacted payload
    Proxy->>Host: Zero-retention mTLS request
    Host-->>Proxy: Typed council report
    Proxy-->>Class: Response
    Class->>Validator: Schema and provenance validation
    alt Invalid/unsupported
      Validator-->>Engine: Reject host report
    else Valid
      Validator-->>Engine: Accepted report
      Engine->>Ledger: Append validated hash-chain entry
    end
  end
  Host-->>Host: Retain no payload or ledger state
```

### 4f. Identity Resolution and Signed Approval

```mermaid
sequenceDiagram
  actor Approver
  participant UI as Engine/VS Code UI
  participant OIDC as GitHub OAuth/OIDC
  participant GitHub as GitHub API
  participant Identity
  participant SoD as Separation-of-duties service
  participant Ledger
  participant Policy

  Approver->>UI: Sign in
  UI->>OIDC: VS Code Auth or enterprise OIDC
  OIDC-->>UI: Verified subject/token context
  UI->>GitHub: Verify GitHub account when MVP
  GitHub-->>Identity: Stable account/issuer evidence
  Identity-->>SoD: principal_id + human type + role
  SoD->>SoD: Compare approver alias set to author/requester
  alt Identity unresolved or same/linked
    SoD-->>UI: Fail closed; approval denied
  else Independent human
    UI->>SoD: Exact canonical exception payload
    SoD->>SoD: Hash payload and verify expiry/role
    SoD->>Ledger: Engine-sign approval and append
    Ledger-->>Policy: Effective signed approval
  end
```

### 4g. Third-Party Agent or MCP Tool

```mermaid
sequenceDiagram
  actor Agent as Third-party agent
  participant Tool as Editor tool/MCP adapter
  participant Trust as Workspace trust
  participant Egress as Egress gate
  participant Engine
  participant Log as Egress audit log

  Agent->>Tool: Request repository/action context
  Tool->>Trust: Workspace trust and destination check
  alt Trust or destination rejected
    Trust-->>Tool: Deny request
  else Allowed
    Tool->>Egress: Raw payload
    Egress->>Egress: Classify, minimize, redact
    alt Sensitive or uncertain
      Egress-->>Tool: Deny or route local/private
    else Approved
      Egress->>Engine: Minimal approved payload
      Engine-->>Egress: Schema-valid result
      Egress->>Log: Append request category, destination, policy/run IDs
      Log-->>Tool: Delivery result
      Tool-->>Agent: Engine result
    end
  end
```

### 4h. Same PR in All Run Modes

```mermaid
sequenceDiagram
  actor Author
  participant PR as GitHub PR
  participant Local as Mode 1 local
  participant CI as Mode 2 CI
  participant Server as Mode 3 server
  participant Proxy as Mode 4 proxy
  participant Host as Mode 4 host
  participant Ledger

  Author->>PR: Create PR with hard-coded secret
  Author->>Local: Save/open file
  Local-->>Author: ADVISORY - NOT THE GATE

  PR->>CI: Trigger workflow
  CI->>CI: Run deterministic secret scan
  CI->>Ledger: Append authoritative CI result
  CI-->>PR: AUTHORITATIVE - CI GATE / Block

  opt Server Mode 3
    PR->>Server: Signed webhook
    Server->>Server: Run/obtain deterministic scan
    Server->>Ledger: Append authoritative server result
    Server-->>PR: AUTHORITATIVE - SERVER GATE / Block
  end

  opt Model B Mode 4
    PR->>Proxy: Signed webhook or CI/API event
    Proxy->>Proxy: Classify/redact council payload
    Proxy->>Host: Approved request
    Host-->>Proxy: Council report
    Proxy->>Server: Validated report
    Server->>Ledger: Append authoritative client result
    Server-->>PR: AUTHORITATIVE - SERVER GATE / Block
  end
```

## 5. Data Flow and Trust Boundaries

```mermaid
flowchart LR
  subgraph T1["Untrusted developer boundary"]
    SRC["Repository/diff"]
    ISSUE["Issue/PR text"]
    AGENT["Third-party editor agent"]
  end

  subgraph T2["Developer workstation boundary"]
    EXT["VS Code extension"]
    LM["VS Code language model"]
    LOCAL["Mode 1 engine"]
  end

  subgraph T3["Customer CI boundary"]
    CI["GitHub Actions runner"]
    CENG["Mode 2 engine"]
  end

  subgraph T4["Customer server boundary"]
    CENG2["Mode 3/4 engine"]
    STORE["PostgreSQL/store"]
    KEY["KMS/Vault signer"]
    PROXY["Forward proxy"]
  end

  subgraph T5["Third-party host boundary"]
    HOST["Stateless Model B host"]
    PROVIDER["Controlled LLM provider"]
  end

  SRC --> EXT
  ISSUE --> EXT
  AGENT -->|"Tool request"| EXT
  EXT -->|"Workspace-trusted, OIDC/mTLS"| LOCAL
  EXT -->|"Classified approved slices"| LM
  CI --> CENG
  CENG -->|"Outbound status/evidence"| STORE
  EXT -->|"mTLS/OIDC"| CENG2
  CENG2 --> STORE
  CENG2 --> KEY
  CENG2 -->|"Minimal redacted payload"| PROXY
  PROXY -->|"Contract/zero retention"| HOST
  HOST --> PROVIDER
  PROVIDER --> HOST
  HOST --> PROXY
  PROXY --> CENG2
```

Trust boundaries include:

- Repository and PR text are untrusted even when they arrive through GitHub.
- Third-party editor models are never authoritative and require the egress gate.
- CI credentials and hosted runners are separate identities and secrets trust zones.
- The client network owns policy, verification, signing, and ledger state.
- The hosted Model B boundary receives minimum redacted payloads and no ledger authority.
- The ledger signing key is isolated in Vault, KMS, or HSM in production.

## 6. Data Model

```mermaid
erDiagram
  REQUIREMENT ||--o{ TRACEABILITY_LINK : has
  DESIGN ||--o{ TRACEABILITY_LINK : has
  CONTROL ||--o{ REQUIREMENT : governs
  CONTROL ||--o{ FINDING : matched_by
  COUNCIL_RUN ||--o{ FINDING : produces
  COUNCIL_RUN ||--o{ BLACKBOARD_VERSION : creates
  COUNCIL_RUN ||--o{ LEDGER_ENTRY : appends
  COUNCIL_RUN ||--o{ EVIDENCE_BUNDLE : includes
  COUNCIL_RUN ||--o{ EXCEPTION : evaluates
  COUNCIL_RUN ||--o{ TRACEABILITY_LINK : linked_by
  EVIDENCE_BUNDLE ||--o{ FINDING : supports
  EXCEPTION ||--o{ LEDGER_ENTRY : signed_by
  LEDGER_ENTRY ||--o{ LEDGER_ENTRY : previous_hash

  REQUIREMENT {
    string req_id PK
    string title
    string status
    json acceptance_criteria
  }
  DESIGN {
    string des_id PK
    string title
    string adr_ref
  }
  CONTROL {
    string control_id PK
    string catalog_version
    string stage
    string enforcement
  }
  FINDING {
    uuid finding_id PK
    string control_id FK
    string severity
    string file
    int line
    string evidence_ref
    string tool
    string fingerprint
  }
  COUNCIL_RUN {
    uuid run_id PK
    string mode
    string authority
    string policy_version
    string status
    string principal_id
  }
  BLACKBOARD_VERSION {
    uuid version_id PK
    uuid run_id FK
    string base_version
    int sequence
    json event_payload
  }
  LEDGER_ENTRY {
    uuid ledger_id PK
    int sequence
    string previous_hash
    string canonical_hash
    string signature
    string key_id
  }
  EXCEPTION {
    uuid exception_id PK
    string payload_hash
    string requester_principal_id
    string approver_principal_id
    datetime expires_at
    string status
  }
  EVIDENCE_BUNDLE {
    uuid evidence_id PK
    string bundle_hash
    string source
    string raw_ref
  }
  TRACEABILITY_LINK {
    uuid link_id PK
    string source_type
    string source_id
    string target_type
    string target_id
  }
```

## 7. Folder Structure

```text
.
|-- extension/
|   |-- src/
|   |   |-- chat/
|   |   |-- tools/
|   |   |-- diagnostics/
|   |   |-- views/
|   |   |-- identity/
|   |   |-- api/
|   |   `-- egress/
|   `-- test/
|-- engine/
|   |-- api/
|   |-- orchestrator/
|   |-- councils/
|   |   |-- requirements/
|   |   |-- design/
|   |   |-- development/
|   |   |-- testing/
|   |   |-- security/
|   |   |-- cicd/
|   |   |-- release/
|   |   `-- audit/
|   |-- policy/
|   |-- memory/
|   |-- evidence/
|   |-- ledger/
|   |-- identity/
|   |-- exceptions/
|   |-- notifications/
|   |-- llm/
|   |-- egress/
|   `-- tests/
|-- catalog/
|   `-- controls/
|-- policies/
|   `-- rego/
|-- connectors/
|   |-- github/
|   |-- scanners/
|   `-- notifications/
|-- evals/
|   |-- fixtures/
|   |-- harness/
|   `-- suites/
|-- infra/
|   |-- docker/
|   |-- compose/
|   |-- helm/
|   `-- terraform/
|-- schemas/
|-- fixtures/
|-- evidence/
|-- docs/
|   |-- requirements/
|   |-- adr/
|   |-- architecture.md
|   |-- mode-matrix.md
|   `-- identity.md
`-- .github/
    `-- workflows/
```

## 8. Design Patterns

### 8.1 Orchestrator

The orchestrator owns routing, policy evaluation, evidence assembly, run state, and
gate publication. It is deterministic for routing and does not accept direct findings
from a council as the gate outcome.

`GateService` projects each `analysis`, `merge`, and `promotion` transition to
Block/Warn/Info. A failed required check blocks only at an authoritative CI/server
merge or promotion boundary; it routes a control-ID-specific notification to the
configured owner. Engine unavailability blocks release/security transitions and
appends both an outage record and a `break_glass_required` record. That record is
not an override; a separate verified human approval is still required. Low-risk
advisory outages produce Warn and never substitute a stale result.

Layer 1 event contracts, YAML routing, severity round limits, budgets, report
validation, escalation, and Tier 0 worker behavior are specified in
[orchestration.md](orchestration.md).

### 8.2 Central Blackboard

The blackboard is a versioned event store/snapshot for council reports and orchestrator
updates. Writes use compare-and-swap against a base version. A committed version is
immutable and linked to evidence and run ID.

Councils receive a `CouncilBlackboard` adapter with private read/write access bound to
their verified council principal and a read-only central view. Central writes are only
available through `ValidatedWriteService` and `CentralMemoryUpdateAgent`: the service
validates the proposal schema, non-empty reason, evidence references, and authorized
council before the update agent appends it. SQLite repository checks enforce this API
boundary in Tier 0 (**NOT FOR PRODUCTION**). The Alembic Tier 1 migration adds PostgreSQL
row-level policies for council namespaces and grants central INSERT only to
`sdlc_memory_update`; `sdlc_council` can read central state but cannot insert there.
Rejected proposals are recorded as append-only rejection codes without persisting the
untrusted proposal payload.

Each version stores a deterministic set/delete diff and periodic full snapshot. Version
reads reconstruct the exact state; timestamp replay, version comparison, and configurable
private retention are provided by the repository. Ledger-referenced private versions are
pinned through pruning. Retention can make unpinned historical private versions
unavailable; central versions are not pruned.

### 8.3 Council-Mode Strategy

Council execution uses a strategy interface for local, CI, server/Model A, and
Model B runtimes. The strategy selects storage, signer, model routing, and connector
behavior; it does not change the council report or policy contract.

Reusable `BaseCouncil`, Collaborative, Competitive, and Hybrid strategies live in
`engine/app/councils/`. They require a private blackboard bound to the same council
namespace, validate every worker response against Pydantic, and record session actions
locally. Collaborative workers analyze in parallel, critique and vote while retaining
dissent and trade-offs; verified deterministic tool evidence outranks votes for factual
questions. Competitive workers retain producer findings and challenger counter-findings.
Hybrid uses LangGraph for bounded analysis/challenge/patch rounds and routes unfinished
work to a human at the ceiling. Agent model aliases and prompt variants are configured
in `engine/app/resources/councils.yaml`.

Repository content remains a JSON-quoted `UNTRUSTED_DATA` block distinct from
instructions and peer context. These interaction results are advisory, never direct gate
decisions. `CouncilTask`/`CouncilOutcome` are not implicitly converted to the existing
`CouncilRunContext`/`CouncilReport` orchestration contract; integration must use an
explicit, schema-validating adapter.

### 8.4 Connector/Adapter

GitHub, scanner, notification, ledger, store, identity, queue, and model providers use
interfaces with Tier 0 and production adapters. Adapters translate external schemas
without mutating normalized evidence.

`engine/app/connectors/base.py` defines source-control, CI, issue-tracker, and scanner
contracts. Councils consume normalized contracts and do not import provider SDKs.
GitHub REST evidence is fetched through the standard-library client; GitLab, Jenkins,
and Azure DevOps are explicit unconfigured stubs that fail rather than returning
success-shaped data. The reusable GitHub Actions job `sdlc-check` creates the
`SDLC Governance / sdlc-check` check run. Before evaluating the PR, it verifies through
the GitHub API that this exact check and independent CODEOWNERS review are required.
Repository administrators must configure that required check; the workflow detects
missing protection but cannot change organization policy.

Customer-side CI runs gitleaks, catalog-configured Semgrep, Trivy, and OSV-Scanner
through pinned reusable workflows. SARIF is retained as a customer artifact and passed
to the engine gate; pull-request engine policy and catalog inputs come from the trusted
base revision. See [scanner-ci.md](scanner-ci.md) for event coverage and configuration.

### 8.5 Repository

Repositories isolate SQL, migrations, and queries behind typed store interfaces.
Tenancy, workspace, role, and evidence partitioning are enforced in query behavior.

### 8.6 Event-Sourced Blackboard

Blackboard updates are immutable version events with actor, reason, evidence, and
sequence. The current state is derived from diffs and periodic snapshots. Private
events outside each council's configured retention are pruned unless ledger-referenced;
central history is never pruned.

The Tier 0 SQLAlchemy/SQLite implementation uses the same repository contract as
Tier 1/PostgreSQL and is explicitly **NOT FOR PRODUCTION**. `engine/migrations/` contains
the Alembic schema and PostgreSQL role/RLS setup. Set
`SDLC_BLACKBOARD_DATABASE_URL` when running Alembic; set
`SDLC_BLACKBOARD_POSTGRES_URL` to include the optional PostgreSQL backend in the shared
blackboard contract tests.

## 9. Security Considerations

| Threat | Control |
|---|---|
| Prompt injection in repository/PR/issues | Treat all repository and external text as untrusted. Sandbox council inputs, constrain tools, reject instructions conflicting with policy, and validate output schemas. |
| Forged or compromised host responses | Model B responses are never trusted without Pydantic/schema validation, source binding, evidence checks, deterministic policy, and client ledger signature. |
| Log or ledger tampering | RFC 8785 canonical JSON, SHA-256 chain, Ed25519 signatures, WORM/object lock, independent export/verify, no update/delete app role. |
| Signing-key compromise | Vault/KMS/HSM key custody, short key use, key IDs, rotation, audit, sealed segments, and independent verification. |
| Council memory writes | Councils submit reports only; central validated-write service owns commit. |
| Token replay/stolen approval | Audience/nonce/state validation, short-lived tokens, step-up authentication, replay records, session expiry. |
| Alias self-approval | Signed account-link registry, principal-set/alias comparison, and unresolved identity fail closed. |
| Unauthorized state mutation | Per-endpoint permission checks from a verified principal/role snapshot; approval routes deny service accounts and bots. |
| Third-party egress | Mandatory classifier/redactor/minimizer and destination policy before every uncontrolled model or agent request. |
| Repository secret exfiltration | Secret and PII detection, sensitive/uncertain fail closed for third-party providers, local/private routing. |
| Supply-chain artifacts | Pin scanners, images, rule packs, policy bundles, evidence converters, and dependency versions. |
| Break-glass abuse | Independent human approver, reason, expiry, scope, signed ledger event, notification and audit review. |
| Notification secret leakage | Sanitized event schema, injected channel transports, HTTPS-only webhook targets, and receipt logs that omit destinations and message bodies. |

## 10. Logging Strategy

Two recorders serve separate purposes:

### Low-Level Per-Council Recorder

- Council start/finish;
- prompt hash and model identifier;
- policy and control versions;
- input classes and omitted/redacted field categories;
- token/latency/budget fields;
- report validation result;
- tool calls and normalized result references.

Raw repository content and secret values are not stored in logs by default.

### High-Level System Recorder

- Run ID, mode, authority, principal ID, stage, status;
- route and policy version;
- gate outcome;
- evidence and ledger references;
- approval/exception and break-glass actions;
- notification and delivery outcome;
- retry and idempotency result.

Both recorders emit structured, correlated events. Production writes to append-only
signed ledger partitions for authoritative actions and a separate operational log for
diagnostics. High-level recorder events and evidence references are linked, not
duplicated into mutable records.

Tier 0 structured console/JSONL output is `NOT FOR PRODUCTION`.

### Ledger integrity, immutability, and confidentiality

Ledger integrity is provided by RFC 8785 canonical entry bodies, a SHA-256 chain over
the previous hash bytes concatenated with canonical body bytes, and Ed25519 signatures.
Entries carry sequence, timestamp, actor, payload, reasoning, previous hash, digest,
signature, and key ID. Verification checks the entire chain and configured anchors even
when the CLI displays only a requested sequence range. Retained public keys verify entries
signed before key rotation.

Immutability is a separate storage control. Tier 0 JSONL segments and local timestamp
anchors are `NOT FOR PRODUCTION`; local sealing is not WORM, and a local anchor cannot
prove that its own file has not been replaced. Tier 1 uses MinIO Object Lock; Tier 2 uses
S3 Object Lock in compliance mode. Buckets must be created/configured for Object Lock and
retention by deployment. RFC 3161 anchoring is implemented through an injected client
that must validate the TSA token and certificate chain; no live TSA client is bundled.

Confidentiality is not provided by the hash chain or signatures. Encryption at rest is a
separate storage/deployment control and is not implemented by the ledger.

## 11. Error Handling Strategy

| Situation | Behavior | Retry |
|---|---|---|
| Mode 1 sidecar unavailable | VS Code shows inconclusive advisory warning; no merge claim | Backoff; never create authoritative status |
| Mode 2 security/release gate unavailable | Required check remains failed/blocked or is not published; stale approval not reused | Retry engine/job using idempotency key |
| Mode 3 server unavailable | Required check remains fail closed; server status not allowed to become Pass | Webhook replay + signed job ID |
| Mode 4 proxy/host unavailable | Client authoritative gate fails closed | Sever host; retry local deterministic checks only |
| Warn/Info policy unavailable | Fail open only when policy explicitly defines Warn/Info and no security/release Block is possible | Retry policy bundle; record warning |
| Council timeout | Reject council result; deterministic gate decides if sufficient evidence; release/security remains fail closed | Limited retry with budget ceiling |
| Invalid council/host report | Reject; no memory write; no evidence without provenance | Do not retry mutated payload |
| Ledger append unavailable | Authoritative gate not passed; release/security stays blocked | Idempotent append on same ledger sequence/key |
| Notification unavailable | Gate decision remains unchanged; append failed delivery/dead-letter event | Bounded exponential retry |
| Duplicate webhook/job | Reuse run ID and idempotency key | No duplicate findings or ledger entries |

No retry may change a final authoritative decision by substituting an advisory or
unverified result.

## 12. Testing Strategy

### 12.1 Deterministic Tests

- Pydantic/JSON Schema contract tests.
- Mode/authority matrix tests.
- R1-R6 policy tests.
- Author != approver tests for same and alias-linked principals.
- Ledger canonicalization, hash chain, and signature verification.
- OPA bundle golden tests.
- Idempotency and replay tests.

### 12.2 Mocked LLM

- Inject fake/recorded model clients behind the model gateway interface.
- Verify that council output cannot mutate deterministic scanner/policy pass/fail.
- Test schema-invalid, partial, contradictory, prompt-injected, and forged-host output.
- Verify sensitive payload routing to local/private models.

### 12.3 Golden SARIF Fixtures

- Pin Semgrep, SonarQube/ZAP adapter output fixtures.
- Verify file/line evidence, fingerprint, control mapping, and provenance.
- Reject missing evidence.
- Test converter version changes and unsupported SARIF features.

### 12.4 Evaluation Harness

- Replay promptfoo, OWASP benchmark, and secret-in-PR scenarios.
- Measure false-negative/false-positive rates, latency, token usage, round count, and
  evidence completeness.
- Separate deterministic gate tests from council quality evaluation.
- Require human approval for compliance-label changes.

### 12.5 Integration and UI Tests

- Extension VS Code API tests.
- Diagnostics source and exact authority label tests.
- Chat/MCP/tool envelope validation.
- GitHub Actions required-check test.
- GitHub App webhook replay test.
- Model B proxy/redactor/host round trip.
- Break-glass and notification receipt test.

## 13. Failure Modes

| Failure | Detection | Gate result | Recovery |
|---|---|---|---|
| Service down | Health, readiness, timeouts, missing run status | Local advisory warning; CI/server release/security fail closed; stale result not reused | Restart/restore service; rerun with same idempotency key |
| LLM timeout | Model gateway deadline and trace | Reject council contribution; deterministic findings still evaluated; release/security fail closed if decision remains unverified | Retry once within fixed budget; otherwise bounded inconclusive |
| Budget exhausted | Token/cost counter | Stop council, mark inconclusive, do not synthesize Pass | Human retry or separate run; no silent downgrade |
| Round ceiling hit | LangGraph round count | Stop graph and reject incomplete council report | Escalate to deterministic review or human; no gate Pass |
| Scanner unavailable | Adapter health/provenance check | Security/release gate fail closed | Pin/restore adapter and rerun |
| Ledger unavailable | Append/verify failure | Authoritative gate cannot Pass | Restore signer/store and append idempotently |
| Identity unresolved | Missing/ambiguous issuer-subject or role | Approval denied; gate remains blocked | Verified identity/link/role repair; no email inference |
| Notification unavailable | Channel receipt/timeout | Gate outcome unchanged; delivery recorded as failed/dead-letter | Retry bounded; notify alternate configured route |
| Policy bundle stale/invalid | Bundle hash/signature test | Fail closed for release/security | Roll back to verified signed bundle and rerun |

## 14. Architectural Invariants

1. Every result carries `mode`, `authority`, run ID, and evidence references.
2. Councils cannot commit central memory directly.
3. A local pass cannot create authoritative evidence.
4. A host response cannot become a gate result before client validation.
5. An approval is invalid if author and approver resolve to the same principal or alias set.
6. An approval record is bound to exact canonical payload hash and expiry.
7. A failed ledger append prevents an authoritative Pass.
8. A stale or unverifiable policy is not equivalent to Pass.
9. Retries use run and ledger idempotency keys.
10. Tier 0 implementations remain replaceable and visibly **NOT FOR PRODUCTION**.

## 15. Five-Stage Finding Trust Pipeline

Every reported claim passes the stages in order:

1. **Deterministic tools** emit scanner/control findings against a pinned repository snapshot.
2. **Council reasoning** may add claims, but cannot bypass later validation.
3. **Evidence check** requires at least one resolvable file+line, tool-output reference,
   or REQ-ID. File+line claims must name the active snapshot and the cited line must
   exist in it. Missing or unverifiable evidence is dropped before judging.
4. **Independent judge** receives only the claim and evidence-checked snippets. The
   complete possible judge route (primary and fallback) must be local/private and have
   no provider/model identity in common with the producer. Output is schema-validated as
   `{verdict, rationale}`. `unsupported` and `uncertain` become `needs review`; uncertain
   claims are explicitly routed to a human.
5. **Human decision** is recorded separately from model output. The authenticated
   feedback API accepts `false_positive` and `accepted_risk` labels using an issuer/
   subject principal ID and a server-authorized workspace. These are precision labels,
   not policy overrides or gate approvals.

The pipeline emits dropped-for-evidence and judge-disagreement counts. False-positive
rate by control is calculated from the latest human feedback per finding:
`false_positive / (false_positive + accepted_risk)`. Unreviewed findings are excluded.
Feedback rows and finding/control mappings are append-only and workspace-scoped in
PostgreSQL; the SQLite adapter is **NOT FOR PRODUCTION**. The authenticated API router
is mounted through `create_app` only when deployment supplies both the feedback store
and verified-principal dependency. PostgreSQL deployment must grant its non-owner
application role membership in `sdlc_feedback_writer`; the application role must not
own these tables or bypass row-level security.

Every result includes its run mode and authority label. Local/editor results are
advisory. This validation stage does not make policy decisions or publish a Blocking
status; only the authoritative CI/server engine may publish that gate outcome.

## IDE API v1 & Extension Integration Notes

- **Versioned IDE Contract (`docs/openapi.json`):** OpenAPI 3.1.0 endpoints under `/v1` with RFC 9457 `application/problem+json` errors, `Request-ID` idempotency, sliding-window rate limiting, offset pagination, and SSE workspace council streaming.
- **Fail-Closed Auth (`ENG-01`):** `create_v1_authenticator(allow_dev_defaults=False)` is enforced in `ci` and `server` modes so static dev tokens cannot be used without an injected `TokenVerifier`, `MTLSClientVerifier`, or host `authenticate` dependency.
- **Ledger & Egress Wiring (`ENG-02`, `ENG-03`):** `DefaultEngineApiService` accepts an injected `LedgerSink` for exception auditability and exposes `POST /v1/egress/prepare` so all extension `vscode.lm` and Language Model Tool outputs pass through the engine's `EgressGate`.
