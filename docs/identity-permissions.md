# Identity Permission Matrix

The matrix uses human principal roles. `service_account` and `bot` principals cannot
approve exceptions or overrides. `auditor` is read-only for authorization decisions.

| Action | Developer | Tech lead | Security engineer | Release manager | Compliance officer | Auditor | Platform admin |
|---|---:|---:|---:|---:|---:|---:|---:|
| View own findings and evidence | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Read ledger | Own scope | Own scope | Yes | Yes | Yes | Yes | Yes |
| Verify evidence/bundle | No | No | Yes | Yes | Yes | Yes | Yes |
| Request exception or override | Yes, own work | Yes | Yes | Yes | Yes | No | Policy-controlled |
| Propose catalog/control edit via PR | Yes | Yes | Yes | Yes | Yes | No | Yes |
| Merge catalog/control edit | No, unless separately role-bound | Yes, if policy | Yes, security rules | No, unless release policy | Yes | No | Policy-controlled |
| Approve developer override | No | Yes | Yes, if scope | Yes, if scope | Yes | No | No |
| Approve security override | No | No | Yes | No | Yes, policy scope | No | No |
| Approve release exception | No | No | Yes, if security | Yes | Yes | No | No |
| Approve break-glass | No | No | Yes, security/release scope | Yes, release scope | Yes | No | Yes, only infrastructure scope |
| Invoke break-glass | No | No | Yes | Yes | Yes | No | Yes |
| Manage role bindings | No | No | No | No | Yes, role review | No | Yes, with compliance review |
| Manage IdP/issuer allowlist | No | No | No | No | Read/approve | Read | Yes |
| Manage notification routing | No | No | Own control route | Own release route | Own compliance route | Read | Yes |
| Mutate ledger/history | No | No | No | No | No | No | No |

## Separation Rules

- A requestor cannot approve their own request.
- An approver may approve only when linked to a resolved human principal.
- A `bot` or `service_account` has no row in the approval actions and is denied.
- Break-glass always requires independent human approver, reason, expiry, run/control
  references, and a signed ledger event.
- Catalog edits require PR review and a policy-defined independent reviewer.
- Auditor access is read-only and does not permit role assignment or approval.
- Platform admin infrastructure authority cannot be used to approve a security or
  release control unless separately assigned to an eligible human role.

## Role Assignment

Role assignments are scoped to:

```text
issuer, subject, principal_id, role, scope, expiry, granted_by_principal_id,
grant_reason, review_status
```

Assignments can be organization-wide or scoped to repository, team, control, or
environment. A more restrictive scope wins. Expired or missing assignments deny the
action. Self-grants are rejected.
