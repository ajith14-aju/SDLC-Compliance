# Company custom control sources

These are draft internal rules and not external-framework claims. A customer
owner must approve this versioned policy set and each mapping before promotion.

- `CUST-001`: repository and artifact naming policy.
- `CUST-002`: prohibited dynamic-code and unsafe-deserialization APIs.
- `CUST-003`: pull requests must carry a requirement traceability marker.
- `CUST-004`: proprietary projects must not introduce GPL-licensed dependencies.
- `CUST-005`: dependency versions and lockfiles must be maintained.
- `CUST-006`: exposed secret material must be removed and rotated.
- `CUST-007`: architecture diagrams identify trust boundaries and external principals.
- `CUST-008`: external data contracts define schemas and validation behavior.
- `CUST-009`: authentication tokens have explicit replay protection.
- `CUST-010`: review code-quality regressions using branch-specific quality metrics.
- `CUST-011`: verify performance-sensitive changes with benchmark or load/latency evidence.
- `CUST-012`: resolve merge-conflict markers before code review.
- `CUST-013`: detect mixed outcomes for the same test, workflow, and commit across distinct CI runs.
- `CUST-014`: require the configured unit and integration status checks to pass on the PR head.
- `CUST-015`: pin external workflow actions, use explicit read-only token permissions, set bounded
  job timeouts, and do not suppress required job or step failures. `pull_request_target` workflows
  must not expose secrets, use protected environments, or execute inline shell.
- `CUST-016`: enforce administrator branch protection, reject branch-review/ruleset bypass actors,
  and inspect GitHub audit evidence for policy overrides.
- `CUST-017`: require the configured number of non-author human approvals on the current PR head
  and require CODEOWNERS review protection.
- `CUST-018`: require a staged rollout plan with an explicit rollback trigger.
- `CUST-019`: preserve schema compatibility using expand-contract migrations and prior-version testing.
- `CUST-020`: review release API changes for backward compatibility.
- `CUST-021`: evaluate release dependencies for vulnerabilities, license policy, and pinned versions.
- `CUST-022`: require a complete secret scan with no exposed keys.
- `CUST-023`: require a reviewed operational runbook with service, monitoring, escalation,
  communications, recovery, and owner information.
- `CUST-024`: require executable rollback steps and a successful rehearsal.
- `CUST-025`: analyze post-release logs and link root-cause evidence for incidents.
- `CUST-026`: configure and test timeout behavior.
- `CUST-027`: configure and test circuit-breaker behavior.
- `CUST-028`: configure and test rate-limit behavior.
- `CUST-029`: compare release exposure with its approved baseline.
- `CUST-030`: compare effective release permissions with their approved baseline.
- `CUST-031`: detect manual or unknown-origin deployments to protected environments.
- `CUST-032`: flag repository permissions above the configured least-privilege role ceiling.
