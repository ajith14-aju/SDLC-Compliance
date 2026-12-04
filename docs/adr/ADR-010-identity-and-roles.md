# ADR-010: Identity, Roles, Signed Approvals, and Separation of Duties

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Security, Compliance
- Technical Story: REQ-011, REQ-014, REQ-015
- Related: [Identity design](../identity.md),
  [Permission matrix](../identity-permissions.md),
  [Threat table](../identity-threat-table.md)

## Context and Problem Statement

"Approver is never the author" must be enforced against verified identities, not prose
or email addresses. The system has human, bot, and service-account actors, several
execution contexts, and notification and approval workflows that can cross GitHub,
the VS Code extension, CI, and enterprise servers.

## Decision Drivers

- Email addresses are mutable and can belong to multiple aliases or accounts.
- Commit, PR, and VS Code actors are not automatically the same person.
- Bots and service accounts cannot supply accountable human approval.
- Signed approval records must bind to exact policy payloads and expiry.
- CI/server runs need to verify identities without trusting repository text.
- Failures in identity resolution must fail closed for approval actions.

## Considered Options

1. Authorize by email, display name, GitHub login, or repository text.
2. Authorize by opaque local account IDs without a verified issuer.
3. Authorize by canonical OIDC issuer plus subject, with typed principals and
   independently verified role bindings.
4. Require hardware-backed signatures for every approval.

Option 1 is rejected. Option 2 is insufficient across GitHub, CI, and enterprise IdPs.
Option 3 is adopted for the MVP and production; option 4 may be added as an optional
user-attributable signature, not as a replacement for the engine-signed record.

## Decision

### Principal Model

The canonical authorization key is:

`principal_id = issuer + "#" + subject`

The issuer must be an allowlisted identity-provider issuer. The subject is the opaque
subject value supplied and verified by that issuer. GitHub OAuth and enterprise OIDC
subjects SHALL remain opaque; email, name, GitHub login, and display name are aliases
only.

Every principal has exactly one of these types:

- `human`: can request and, where its role permits, approve.
- `service_account`: non-human workload identity; cannot approve exceptions or overrides.
- `bot`: automated GitHub, CI, or council identity; cannot approve exceptions or overrides.

### Identity Sources

- MVP extension: VS Code Authentication API obtains GitHub OAuth. The engine verifies
  the GitHub access token using GitHub API/user identity endpoints and records issuer
  plus stable subject.
- MVP CI: GitHub Actions obtains workload identity. A GitHub App installation or OIDC
  subject is used for service/bot identity. Repository text cannot claim an actor.
- MVP server: GitHub OAuth or enterprise OIDC, where configured, is exchanged and
  validated before the server creates the principal session.
- Later: enterprise OIDC provides human identities. SSO/SCIM/group synchronization can
  supply role claims or role bindings, but issuer+subject remains the authorization key.

Only verified principals may create or approve records. Email-only or claimless sessions
are non-authorizing identities.

### Separation of Duties

An override or approval is denied when:

- requester and approver resolve to the same principal ID;
- principals are linked as known aliases or co-accounts;
- approver type is not `human`;
- approver is missing or lacks the required role;
- identity resolution is unresolved or ambiguous;
- authentication evidence is missing, stale, expired, or replayable outside policy;
- the approver's role snapshot does not permit the target gate or break-glass action.

Aliases and account links are administrative identity records signed and audited.
Alias resolution is closed-set: it applies only to explicitly verified links. When
identity cannot be resolved, approval actions fail closed. Request creation may remain
available as non-authoritative, but it cannot be approved or used to bypass a gate.

### Signed Approval Record

An approval SHALL contain:

- approver `principal_id`;
- approver principal type and role snapshot;
- authentication time and authentication session/assurance reference;
- exact exception or override canonical payload;
- payload SHA-256 hash;
- requested principal and author/principal set;
- reason;
- requested scope and expiry;
- policy/control/run references;
- issuer and subject verification evidence;
- engine key ID and Ed25519 signature;
- ledger sequence/hash/previous hash.

The approval is canonicalized using RFC 8785, hashed with SHA-256, signed by the
engine key, and appended to the signed hash-chain ledger. It is never rewritten.
The ledger stores identity-link events, role-binding changes, and approvals as
append-only records.

Optional user-attributable signatures:

- Sigstore keyless OIDC can bind a user identity to the approval artifact, but adds
  identity-provider, Rekor/fulcio availability, and keyless-certificate lifecycle
  dependencies.
- WebAuthn can prove possession of an enrolled authenticator and may use a user
  gesture, but needs reliable enrollment/recovery and cross-device enrollment policy.
- Both are optional attestations. They do not replace the engine-signed approval,
  principal separation check, or ledger entry.

### Notifications

Notification routing uses control owner, CODEOWNERS, role, and the run/exception
subject. GitHub PR comments, email, Slack/Teams, and VS Code notifications are supported.
Sensitive payload fields are omitted; the notification carries run IDs and evidence links.

Delivery retries are idempotent. Each attempt, result, provider receipt or
provider-specific message ID, timestamp, recipient principal/role (not a secret),
and final delivery disposition are appended to the audit log.

## Consequences

### Positive

- Author/approver separation is checkable against immutable principal IDs.
- Ledger and approval records are independently verifiable.
- Human approval cannot be fabricated with an email or GitHub login alone.
- Bots and service accounts remain useful for automation without approval privilege.
- Notification failures remain auditable and do not silently approve an exception.

### Negative

- Commit-email identity mapping is imperfect and requires verified GitHub/App or
  enterprise OIDC evidence.
- Account linking introduces administrative risk and operational review burden.
- Optional WebAuthn/Sigstore signatures add enrollment and availability requirements.

### Mitigations

- Use GitHub verified commit data and PR login only as evidence, never authorization.
- Require two-person review for alias and role-binding changes.
- Cache role snapshots only inside signed, expiry-bounded sessions.
- Fail closed for missing identity; never infer human identity from repository text.

