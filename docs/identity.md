# Identity, Roles, and Notifications

**@design DES-10**

This design implements REQ-011, REQ-014, and REQ-015. It is normative for approvals,
exceptions, break-glass, role bindings, and notifications.

## Principal Model

`principal_id` is the canonical authorization key:

```text
issuer + "#" + subject
```

The issuer is an allowlisted IdP or GitHub OAuth issuer. The subject is the opaque,
verified subject emitted by that issuer.

Example shape only:

```text
github:https://github.com#12345678
oidc:https://idp.example.com#550e8400-e29b-41d4-a716-446655440000
```

Do not key authorization to email, GitHub login, display name, or commit author name.

| Principal type | Examples | Approval authority |
|---|---|---|
| `human` | Developer or role holder authenticated interactively | Allowed only for an explicitly assigned role |
| `service_account` | CI deployment identity or server workload | Never approve exceptions or overrides |
| `bot` | GitHub App, notification bot, council bot | Never approve exceptions or overrides |

GitHub App installations and CI OIDC identities are service principals/bots. An identity
metadata field naming a human does not convert the principal type to human.

For server-side GitHub App ingress and publication, see
[github-app-integration.md](github-app-integration.md). The App identity may dispatch
verified events and publish an engine-authorized Check Run, but it can never approve
overrides, exceptions, or break-glass requests.

## Author Resolution

The system resolves identity through separate evidence sets. The result is a verified
human `principal_id`, or unresolved:

1. **Commit author**
   - Prefer a valid GitHub App/verified commit association and verified commit signature.
   - Map a verified GitHub commit association to the GitHub account subject.
   - A commit email, even one returned by GitHub noreply domains, is not proof without
     a verified GitHub account mapping.
   - Unverified email or unsigned commit text cannot resolve authorization identity.
2. **PR author**
   - Resolve the authenticated GitHub PR `sender`/`user.id` to the GitHub principal.
   - Verify the identity against the GitHub API and record issuer+subject.
   - Repository text or PR body cannot name or elevate a principal.
3. **Local VS Code session**
   - The VS Code Authentication API obtains a GitHub OAuth token.
   - The extension calls the GitHub API and binds the token to GitHub issuer+subject.
   - The engine receives only the verified server-side principal result, never an
     extension-supplied email or login claim.
4. **Enterprise OIDC**
   - Validate issuer, audience, signature, expiry, subject, and nonce/state.
   - Map the stable subject plus issuer to the human principal.
   - Use SCIM/group claims only for role binding, never as a replacement for principal_id.

### Multiple Identities and Merge History

| Situation | Resolution |
|---|---|
| Multiple emails | Treat as aliases only if linked to the same verified principal. No email equality is used for approval. |
| Multiple accounts | Keep each issuer+subject separate unless an approved, signed account-link record joins them. |
| Co-authors | The PR/requesting author is the PR principal. Co-authors are recorded as additional contributors, not approvers unless independently resolved to principals. |
| Squash merge | Author sets are derived from the original commit/PR evidence and copied as immutable evidence. The merger principal is distinct. |
| Bot commits | Principal type is `bot`; bots are contributors, never approvers. |
| Unknown commit identity | Author set is unresolved. It may create an approval request, but cannot satisfy approval separation or break-glass. |

## Account Aliases and Separation of Duties

Alias and linked-account records contain issuer/subject pair(s), verification evidence,
reviewer, purpose, creation time, expiry if temporary, and status. Changes require
two-person review and are append-only.

For separation of duties, compare both canonical principal IDs and alias groups:

- Reject same principal.
- Reject overlapping known aliases.
- Reject approver type `service_account` or `bot`.
- Reject approver lacking the required role snapshot.
- Reject unresolved, stale, ambiguous, or unverified identities.

Approval identity resolution failure returns a denial. The finding remains No-Go or
blocked for release/security gates. It is not transformed into Warn, advisory, or
pass.

## Identity Acquisition by Runtime

| Runtime | How identity is obtained | Trust and enforcement |
|---|---|---|
| VS Code/MVP | VS Code Authentication API obtains GitHub OAuth; GitHub API verifies user/account | Extension never supplies authorization decisions. Server validates token and principal. |
| CI runner | GitHub Actions OIDC or GitHub App installation identity | CI identity is service/bot. It may publish status and evidence, but cannot approve. Human approval is a separate verified session. |
| Company server | OIDC or VS Code-provided GitHub OAuth session exchanged at the server | Server validates issuer/audience/signature/expiry and creates server session bound to principal ID. |
| Mode 4 forward proxy | Passes only authenticated principal context and mTLS/OIDC workload identity | Proxy cannot elevate author to approver. Client engine remains ledger authority. |

## Role Model

Roles are assigned to human principals through reviewed bindings. Role assignment is
separate from the principal record and is signed/audited. An account is denied a role
when issuer/subject, type, or expiry is invalid.

See [identity-permissions.md](identity-permissions.md) for the complete permission matrix.

## Signed Approval Record

An approved exception/override record SHALL contain:

- approval ID and request ID;
- approver `principal_id`;
- approver principal type and exact role snapshot;
- authentication time and assurance/session reference;
- canonical exact exception/override payload;
- SHA-256 hash of canonical payload;
- author/requesting principal set;
- reason and scope;
- expiry timestamp and issue timestamp;
- control IDs, run ID, policy version, evidence references;
- issuer allowlist result and subject verification;
- engine key ID;
- Ed25519 signature;
- ledger sequence and previous hash.

The payload is canonicalized with RFC 8785/JCS. The engine signature does not prove
human intent by itself; it proves that the engine accepted a verified, authorized
human approval.

## Exception and Break-Glass Lifecycle

Override lifetime defaults to 24 hours and is capped at 30 days by the trusted
[override policy](../engine/app/policy/override_policy.yaml). The request API derives
`requested_by` from the verified session. A different authorized human must approve;
the signed exception and expiry events are appended to the ledger. The Go/No-Go
projection shows active, expired, and ineffective exceptions, and an expired exception
does not waive a control.

The SQLAlchemy override store is a durable status projection, not the source of truth;
the signed append-only ledger is authoritative. Use Alembic migration
`0005_override_requests` on PostgreSQL and grant the application role membership in
`sdlc_override_writer`. SQLite schema helpers and the in-memory request store are
**NOT FOR PRODUCTION**.

Break-glass is permitted only after a matching fail-closed outage has been recorded
and an authorized non-author human provides a reason and policy-bounded expiry. The
offline request is appended to the local ledger and reconciled exactly once into the
central ledger when connectivity returns. Reconciliation is evidence only: it does
not itself approve an override or unblock a gate.

## MVP Implementation Contract

The Python engine implements the contracts in `engine/app/identity/`:

- `Principal` derives `principal_id` from issuer and subject. The GitHub subject is
  the numeric account ID returned by the authenticated `/user` API; commit/PR
  display names and email fields are not identity evidence.
- `IdentityResolver` consumes verified GitHub account IDs for OAuth sessions, PR
  authors, commit authors, co-authors, and squash-merge contributors. Unknown or
  unverified IDs remain unresolved. Only reviewed, active linked-account records
  expand the separation-of-duties alias group.
- `RoleBinding` rejects self-grants and requires an approved, scoped, expiring
  assignment. The authentication dependency supplies a current role snapshot to
  `VerifiedPrincipal`; endpoints do not accept roles from request bodies.
- `ApprovalService` requires a live token, resolved authors, a matching human role,
  and non-overlapping principal/alias groups. It signs the canonical approval with
  the injected engine `Signer` and appends the approval and signature to the ledger.
- State-changing feedback, approval, egress, and gate routes enforce permission
  checks. The gate transition API accepts only an explicitly authorized CI/server
  service principal; service accounts and bots are rejected for human approvals.
- `create_app` mounts approval routes only when the host injects verified
  authentication, an approval service, and a trusted request store. The default
  module-level app does not invent an identity provider or storage configuration.

Notification channel adapters use injected transports for GitHub PR comments,
email, Slack/Teams webhooks, and VS Code. Routing selects control owners first,
then the last matching CODEOWNERS rule, then the configured role route. Delivery
attempts and receipts are append-only ledger events; destinations, webhook URLs,
and notification bodies are not copied into those audit events.

### Optional User-Attributable Signatures

| Mechanism | Benefit | Trade-off | Deployment policy |
|---|---|---|---|
| Sigstore keyless OIDC | User-attributable cryptographic identity; suitable for recorded release/exception attestations | Certificate/issuer/Rekor dependencies, short certificate lifetimes, privacy and retention concerns | Optional external attestation; never sole authorization decision |
| WebAuthn | Phishing-resistant possession and user gesture; recovery and device assurance are explicit | Enrollment/recovery/fido-authenticator compatibility, availability | Optional for step-up approval; denied when authentication assurance is not met |
| Engine Ed25519 signature | Stable ledger signature over exact approval payload | Does not independently prove the human's intent | Mandatory |

An optional signature does not replace engine verification of principal, role,
separation of duties, expiry, or ledger signature.

## Notification Routing

Events include:

- Block;
- override requested;
- override approved/rejected/expired;
- break-glass;
- gate infrastructure failure;
- alias or role-binding change;
- ledger verification failure.

Routing precedence:

1. Explicit control owner.
2. Matching CODEOWNERS owners for affected files/packages.
3. Role routes: security engineer for security controls, release manager for release,
   compliance officer for policy/catalog, platform admin for infrastructure.
4. Requesting/affected principal if a human and a policy permits direct notification.

Supported channels:

| Channel | Use | Security constraints |
|---|---|---|
| GitHub PR comment | PR-aware gate and review state | Use run ID/evidence link, no secret values or redacted payload bodies |
| Email | Durable owner/approver notification | Principal ID remains authorization key; email is delivery metadata only |
| Slack / Teams webhook | Operational routing | Store webhook in secret manager; classify destination; redact sensitive details |
| VS Code notification | Interactive local/extension state | Always include authority label and never imply merge authority |

### Delivery and Retry Contract

- Every notification uses an idempotency key derived from event ID and channel.
- Retries use bounded exponential backoff and a dead-letter record after the configured
  retry limit.
- A channel failure is recorded but does not retroactively approve or reject a gate.
- Delivery receipts include attempt count, provider status/receipt ID, timestamp,
  recipient route, channel, and final disposition.
- All delivery records are appended to the audit log and never mutate the original event.

## Open Customer Questions

- Which IdP, issuer URL, tenant, and supported protocols will be used for MVP and
  enterprise rollout?
- Is GitHub Enterprise Managed Users an identity source, and are GitHub subject IDs
  stable across organizations and account migrations?
- Is enterprise SSO mandatory, and is MFA/step-up assurance required for approvals?
- Will SCIM provision users and role groups?
- Which GitHub or IdP groups map to developer, tech lead, security engineer,
  release manager, compliance officer, auditor, and platform admin?
- Can group synchronization be reviewed and signed independently of IdP admins?
- Is WebAuthn required or optional for break-glass and which authenticators are accepted?
- Is a keyless Sigstore identity acceptable, and which Fulcio/Rekor trust roots are
  approved?
- What notification channels, retention, tenant restrictions, and delivery SLAs apply?
