# ADR-009: Mode Matrix and Authority

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Product, Security
- Technical Story: REQ-017
- Related: [Mode matrix](../mode-matrix.md), [ADR-011](ADR-011-engine-connectivity.md),
  [ADR-008](ADR-008-privacy-egress-and-llm-routing.md)

## Context and Problem Statement

The same governance engine can run on a developer machine, in CI, on a company server,
or through a Model B hosted-compute boundary. If mode is not explicitly coupled to
authority, editor feedback can be mistaken for a merge result or a CI run can be
indistinguishable from an advisory preview.

The Technical & Architecture Report v2.0 also requires only CI or server engine runs
to publish a Blocking result. The architecture therefore needs an explicit mode contract,
not UI-only conventions.

## Decision Drivers

- Local feedback must never create or publish merge authority.
- A gate result must be backed by evidence and an authoritative run.
- CI must work without an inbound endpoint.
- Model B must preserve a client-owned decision boundary and ledger.
- The extension must render engine decisions and must not become a second policy engine.
- Tier 0 components are demonstrations and are not production components.

## Considered Options

1. Allow any mode to publish enforceable results.
2. Let the VS Code extension decide which findings block.
3. Keep four deployment modes and separate them from a shared engine by authority,
   ledger ownership, connectivity, and model routing.

## Decision

Adopt option 3. The four modes are:

| Mode | Runtime boundary | Authority |
|---|---|---|
| 1 - Local sidecar | Developer machine | Advisory only |
| 2 - CI runner | Customer CI job | Authoritative |
| 3 - Server, Model A | Company server | Authoritative |
| 4 - Managed, Model B | Client engine/server plus customer-controlled forward proxy | Authoritative on the client side; hosted host computes only |

Mode is independent from authority outcome: the local mode must not report
`authority=authoritative`, and every run must carry both `mode` and `authority`.

Exact authority labels are:

- `ADVISORY - NOT THE GATE`
- `AUTHORITATIVE - CI GATE`
- `AUTHORITATIVE - SERVER GATE`
- `AUTHORITY UNKNOWN - NO DECISION` for missing, stale, or unverifiable authoritative state

Use an ASCII hyphen in machine-controlled UI strings. The exact label is not
free-form copy and must be reused at every authority surface.

### Rules

- **R1.** Modes 2, 3, and 4 may produce authoritative results. Mode 1 may not.
- **R2.** Only a CI or server engine run may write an authoritative ledger entry or
  cite evidence as gate evidence. Mode 1 never writes it.
- **R3.** The MVP gate is mode 2. It needs no inbound network. Mode 3 is also
  authoritative but requires GitHub App/webhook reachability only for event-driven
  server operation. Mode 4 has the same client-side reachability boundary plus a
  customer-controlled forward proxy.
- **R4.** One codebase and policy implementation serve all modes. Configuration,
  stores, signers, and adapters vary; policy and result contracts do not fork.
- **R5.** When mode 1 disagrees with an authoritative result, the authoritative
  result wins. The reconciliation must be explicit and visible in the UI.
- **R6.** Failure behavior is gate-specific and recorded. Release and security gates
  fail closed; warn/info gates follow policy and must not silently become merge gates.
  Advisory mode may fail open only with a visible inconclusive warning.

### MVP Gate

Adopt GitHub Actions reusable workflow execution (mode 2) as the MVP. It is selected
because it has no inbound network dependency, uses normal GitHub Actions secrets and
OIDC-compatible credentials, and publishes a required status check through the Checks
or commit-status API. Mode 3 remains the enterprise event-driven target, but requires
a publicly/privately reachable webhook endpoint, GitHub App private-key custody,
installation and repository permissions, and inbound network operations.

### Model B Mapping

- The customer forward proxy is an ingress/egress boundary inside mode 4.
- The client company server is the engine and authoritative decision boundary in
  mode 4. It owns the run record and ledger entry.
- The stateless hosted Model B host is an uncontrolled model host and council
  compute endpoint, not a separate engine mode. It receives only classifier-approved,
  redacted payloads and retains no authoritative evidence or ledger.
- The forward proxy and client server SHALL be able to sever hosted-compute access.
- The report's Model B architecture and this mode matrix therefore describe the same
  mode 4 deployment, not a combination of modes 3 and 4.

### UI and Failure Contract

- The extension SHALL render `mode`, `authority`, run ID, evidence references, and
  gate outcome supplied by the engine. It SHALL not calculate a gate decision.
- A stale, missing, signature-invalid, or non-verified authoritative response is
  `AUTHORITY UNKNOWN - NO DECISION`, never downgraded to advisory presentation.
- Release/security gates fail closed and require signed break-glass approval with
  reason, expiry, and an approver principal who is not the work author.
- Warn/info gates fail open only when the policy explicitly assigns that outcome.
- Retries are idempotent and SHALL NOT duplicate findings or ledger entries.

## Consequences

### Positive

- Eliminates local/authoritative ambiguity across chat, diagnostics, PR comments,
  status, and reports.
- Gives CI a usable MVP without an inbound service.
- Keeps hosted models outside the authoritative ledger boundary.
- Preserves one engine implementation and testable policy contract.

### Negative

- CI and server parity require shared integration tests and identical policy bundles.
- Model B adds proxy and contract-termination operations.
- Mode 2 status delivery and branch protection must be configured in every repository
  or organization policy layer.

### Mitigations

- Test mode/authority combinations at the API, extension, and connector boundaries.
- Deny unknown authority in UX and policy.
- Use repeatable signed evidence and idempotency keys.
- Add deterministic break-glass tests with separation of duties.

