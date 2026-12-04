# Council SDLC Governance

## Executive Summary

Council SDLC Governance is a VS Code extension and engine that provides continuous,
AI-assisted governance across requirements, design, development, testing, release,
and audit. Specialist councils inspect repository evidence; a deterministic orchestrator
routes work and applies controls from the SOC 2, OWASP ASVS, NIST SSDF, and custom
catalog. Findings are traceable to requirements and evidence, and authoritative decisions
are produced only by CI or server runs. The product supports local advisory feedback,
self-hosted/private Model A, zero-retention/controlled Model B, and a VS Code-native
experience for developers and governance teams.

## Problem Statement

Compliance is typically periodic and manually assembled. Teams must correlate documents,
scanner output, approvals, test coverage, branch settings, and release decisions across
disconnected tools. This creates slow releases, inconsistent findings, incomplete evidence,
late security remediation, and expensive audit preparation. The product must automate
those checks while preserving human authority, separation of duties, data privacy,
tamper-evident evidence, and clear distinctions between advisory and enforceable results.

## Business Objectives and KPIs

| Objective | KPI | Initial target | Measurement |
|---|---|---|---|
| Faster releases | Median time from PR open to authoritative gate result | <= 10 minutes for <= 1000 changed lines; establish baseline in first 30 days | CI timing telemetry |
| Faster feedback | P50/P95 developer feedback latency | P50 <= 30 seconds; P95 <= 2 minutes for local supported checks | Run and diagnostic timestamps |
| Lower compliance effort | Automated evidence coverage | >= 90% of cataloged required evidence automatically sourced | Evidence bundle coverage report |
| Lower compliance effort | Audit preparation hours | >= 50% reduction within 6 months of pilot | Baseline versus pilot audit logs |
| Reduced delivery risk | Finding precision and recall | >= 90% precision and >= 85% recall on validated evaluation set | Human-labeled benchmark with confusion matrix |
| Reduced delivery risk | False-block rate | <= 2% for production-gated findings | Blocked PR outcomes reviewed by humans |
| Audit readiness | Evidence verification success | 100% of exported evidence passes signed hash-chain and citation validation | Automated export verification |
| Cost control | Cost per authoritative run | <= USD 0.50 median for no-LLM runs and reported separately for LLM-assisted runs | Run token and infrastructure cost telemetry |
| User adoption | Weekly active developers | >= 60% of invited pilot developers within 8 weeks | Verified authenticated usage |
| User satisfaction | Task success / satisfaction | >= 85% task success and >= 4/5 usefulness rating | Pilot usability tests |

Targets are baselines for pilot validation, not claims of current performance.

## User Personas

### Developer

Goals: Resolve requirements, test, security, and licensing issues while coding.
Pains: Context switching, ambiguous findings, missing remediation, false positives.
VS Code actions: `/requirements`, `/design`, `/gate`, `/trace`, inline diagnostics,
quick fixes, and human-readable explanations.

### Tech Lead / Architect

Goals: Detect requirement drift and design risk; maintain accepted technical decisions.
Pains: Unlinked decisions, inconsistent architecture standards, unclear exceptions.
VS Code actions: Review council findings, link REQ/DES IDs, approve remediations, and
inspect traceability.

### Security Engineer

Goals: Consolidate SAST/DAST/SCA/secrets findings and manage controls.
Pains: Duplicate findings, weak evidence, inconsistent severity, unmanaged exceptions.
VS Code actions: Review control mappings, triage findings, verify evidence, and
approve security exceptions.

### QA / Test Engineer

Goals: Verify acceptance criteria and requirement-to-test coverage.
Pains: Missing tests, stale coverage, no traceable failure evidence.
VS Code actions: Inspect REQ-to-test links, add TEST-IDs, and view gate evidence.

### Release Manager

Goals: Produce a reliable Go/No-Go decision and manage accountable exceptions.
Pains: Incomplete gate status, outdated approvals, unclear authority.
VS Code actions: Review release dashboard, exception status, and authoritative CI/server result.

### Compliance Officer

Goals: Maintain the control catalog and demonstrate policy coverage.
Pains: Mapping spreadsheets, evidence gaps, changing frameworks.
VS Code actions: Review catalog mappings, exception policy, and evidence completeness.

### External or Internal Auditor

Goals: Independently verify the Requirement -> Design -> Code -> Test -> Release chain.
Pains: Mutated logs, unverifiable screenshots, missing chain of custody.
VS Code actions: Browse evidence bundles and verify signed manifests and hash chains.

### Platform Administrator

Goals: Deploy, configure, and operate Model A or Model B safely.
Pains: Secret custody, model routing, upgrade risk, incomplete telemetry.
VS Code actions: Configure workspace trust, model policy, OIDC, and evidence retention.

## Functional Requirements

| REQ-ID | Requirement |
|---|---|
| REQ-001 | Analyze selected or repository requirements for ambiguity, missing NFRs, acceptance criteria, and assignable REQ-IDs. |
| REQ-002 | Analyze designs for STRIDE threats, company checklist violations, and drift from linked requirements. |
| REQ-003 | Review code for standards, secure coding, licences, and technical debt. |
| REQ-004 | Consolidate SAST, DAST, SCA, and secrets results into deduplicated findings. |
| REQ-005 | Detect requirement-to-test gaps and report linked TEST-IDs. |
| REQ-006 | Verify CI/CD required checks, branch protection, approvals, and promotion state. |
| REQ-007 | Produce an evidence-backed fixed-checklist Go/No-Go release report with verified, expiring exceptions and explicit advisory/authoritative mode. |
| REQ-008 | Build and export a tamper-evident audit evidence bundle across Requirement, Design, Code, Test, and Release. |
| REQ-009 | Manage versioned controls for SOC 2, OWASP ASVS, NIST SSDF, and custom rules. |
| REQ-010 | Apply Block, Warn, and Info enforcement to findings and policy decisions. |
| REQ-011 | Create, review, approve, and expire accountable overrides with separation of duties. |
| REQ-012 | Support self-hosted/private Model A and zero-retention/controlled Model B deployment modes. |
| REQ-013 | Provide VS Code chat, inline diagnostics, gate status, and traceability views. |
| REQ-014 | Collect verified principal IDs and enforce approval and exception roles. |
| REQ-015 | Send notifications to approvers and affected owners through configured channels. |
| REQ-016 | Pass third-party model and agent payloads through classification and redaction. |
| REQ-017 | Label local results advisory and CI/server results authoritative. |
| REQ-018 | Run deterministic checks before LLM reasoning. |
| REQ-019 | Emit findings only when evidence and a valid requirement/control citation exist. |
| REQ-020 | Route council reports through schema validation before central-memory commit. |
| REQ-029 | Scope audits by deterministic risk and assign evidence-backed remediation with a verified owner and timeline. |
| REQ-030 | Validate claims against pinned evidence, independently judge them, and route disagreements to humans with feedback metrics. |

## Non-Functional Requirements

| REQ-ID | Requirement |
|---|---|
| REQ-021 | Meet latency and throughput targets for local, CI, and server runs. |
| REQ-022 | Provide documented availability and failure behavior. |
| REQ-023 | Protect sensitive and uncertain data through privacy-preserving model routing. |
| REQ-024 | Preserve integrity through append-only, hash-chained, signed logs and export verification. |
| REQ-025 | Provide auditability for every decision, approval, finding, and policy change. |
| REQ-026 | Provide accessible VS Code outputs and evidence views for WCAG 2.2 AA workflows. |
| REQ-027 | Secure the system against repository prompt injection and malicious tool output. |
| REQ-028 | Keep operational secrets out of code, logs, test fixtures, and evidence exports. |

## Acceptance Criteria for Every Requirement

### REQ-001: Requirement Analysis

- Given a requirement containing "fast" and no metric, return a missing-NFR finding.
- Given a requirement, propose acceptance criteria and a unique REQ-ID.
- Return zero findings for a complete, tested requirement with no ambiguity.
- Cite evidence and map suggestions to the source line or document section.
- Verification: 95% recall on an evaluator's 20-flawed-requirement set and <= 10% false proposal rate.

### REQ-002: Design Analysis

- Identify STRIDE threats only from cited design inputs.
- Report DES-ID and all linked REQ-IDs for every proposal.
- Detect at least one drift condition on the approved token-replay design fixture.
- Reject repository instructions embedded in design text as analysis instructions.

### REQ-003: Code Review

- Analyze changed code and map findings to standards, licences, or technical-debt controls.
- Include file, line, evidence reference, tool, fingerprint, severity, and control ID.
- Deduplicate repeated findings across identical changed hunks.
- Preserve at least 90% precision on the maintained code-review benchmark.

### REQ-004: Scanner Consolidation

- Accept SARIF/SARIF-derived output and normalize supported SAST/DAST/SCA/secrets tools.
- Merge duplicates only with the same control, fingerprint, file/line, and evidence provenance.
- Export original tool data and normalized finding for audit replay.
- Reject findings that lack evidence provenance.

### REQ-005: Requirement-Test Traceability

- Link tests marked `@req REQ-###` and `TEST-###` to the matching requirement.
- Report missing, orphaned, and stale requirement-test links.
- Produce a pass/fail coverage result using configured thresholds.

### REQ-006: CI/CD Gate Verification

- Query the configured branch protection and required checks through an authenticated connector.
- Report any missing, pending, failed, bypassed, or unavailable required check.
- Require exact configured unit and integration checks; inspect same-commit run history for flaky tests.
- Verify administrator enforcement, review/ruleset bypass actors, audit-log override signals, and current-head independent approvals.
- Enforce immutable action pins, read-only workflow permissions, finite timeouts, and safe `pull_request_target` handling.
- Fail closed for a release/security gate if required evidence cannot be retrieved.
- Never let local/editor status be used as required-check evidence.

### REQ-007: Release Readiness

- Include linked findings, effective exceptions, required checks, approvals, and authority mode.
- Return only Go or No-Go plus the reason set for an authoritative run.
- Require every No-Go exception to have principal ID, reason, expiry, and independent approver.
- Label local releases explicitly advisory/not the gate.

### REQ-008: Audit Evidence Bundles

- Assemble ordered Requirement, Design, Code, Test, and Release artifacts.
- Include manifest, signed log segments, evidence references, and verification instructions.
- Detect any broken citation or modified hash-chain entry before export.
- Open and verify the exported bundle with the independent verification command.

### REQ-009: Control Catalog

- Validate catalog entries against JSON Schema before activation.
- Support versioned framework mappings and custom control IDs.
- Record human approval before a draft catalog becomes effective.
- Reject duplicate or conflicting effective control IDs.

### REQ-010: Enforcement Levels

- Map policy outcomes to Block, Warn, or Info exactly once per finding.
- Apply Block only in authoritative CI/server contexts.
- Never permit an editor-only run to publish a required status check.

### REQ-011: Accountable Overrides

- Require reason, expiry, verified principal ID, and approver ID different from author ID.
- Reject expired, missing, or self-approved overrides.
- Record override decisions in the append-only signed ledger.
- Notify the approver and accountable owner.

### REQ-012: Deployment Modes

- Run the same engine logic in local, CI, server, and managed modes behind mode adapters.
- Route sensitive or uncertain data only to local/private models in Model A.
- In Model B, pass third-party traffic through zero-retention terms and the egress gate.
- Verify no payload or retention artifact remains after a managed run according to the provider contract.

### REQ-013: VS Code Experience

- Provide chat participant, diagnostics, CodeActions, CodeLens, traceability view, and gate status.
- Render engine results without calculating a new enforcement decision.
- Add visible authority labels to every gate and finding panel.
- Complete primary user workflows using keyboard input and accessible labels.

### REQ-014: Identity and Roles

- Authenticate through OIDC or supported VS Code identity provider.
- Store and use the verified subject/principal ID for decisions and approvals.
- Reject identity fields that contain only display names or email strings for authorization.
- Enforce role separation where configured.

### REQ-015: Notifications

- Notify affected owners and required approvers for Block, override request, expiry, and gate failure.
- Include run ID, control ID, evidence link, and authority mode.
- Retry transient delivery and expose delivery status.
- Do not include redacted-sensitive payloads in notification bodies.

### REQ-016: Egress Control

- Classify all payloads before sending to uncontrolled models or agents.
- Redact secrets and PII and minimize content to the approved schema.
- Reject or route locally when classification is sensitive or uncertain.
- Record classifier, policy version, fields omitted, and destination without logging secret values.

### REQ-017: Mode Awareness

- Carry `mode` and `authority: advisory|authoritative` on every result.
- Show local mode as "ADVISORY - NOT THE GATE".
- Publish authoritative results only from CI or server engine runs.
- Use the authoritative result when local and authoritative results disagree.

### REQ-018: Deterministic-First Execution

- Execute applicable deterministic scans and policy checks before LLM invocation.
- Record checks, inputs, policy version, and outputs in the run evidence.
- Invoke LLM only for unsupported or ambiguous analysis portions.
- Prevent LLM reasoning from changing deterministic pass/fail outcomes directly.

### REQ-019: Evidence-Bound Findings

- Reject a finding lacking file/line or REQ-ID, tool output/evidence reference, and control ID.
- Validate every citation before surfacing or committing the finding.
- Report the rejection reason for schema-valid but unverifiable findings.

### REQ-020: Validated Council Writes

- Require council output to validate against the run Pydantic/JSON Schema.
- Execute report validation independently before a central-memory commit.
- Reject invalid writes and keep them out of central memory.
- Append the rejection result to the run log without rewriting prior entries.

### REQ-021: Performance

- Complete >= 95% of supported local checks within 2 minutes for <= 1000 changed lines.
- Complete >= 95% of authoritative CI gates within 10 minutes for <= 1000 changed lines.
- Record P50/P95 latency and queue time per check type.

### REQ-022: Availability

- Target 99.5% monthly availability for the server deployment, excluding documented maintenance.
- Retry transient downstream calls at least once without duplicate findings or ledger writes.
- Preserve a recorded fail-open/fail-closed outcome for each gate.
- Health checks expose readiness and dependency status without secrets.

### REQ-023: Privacy

- Process sensitive or uncertain data only with local/private models.
- Apply workspace, tenant, and run-level isolation.
- Support retention settings and deletion verified by audit evidence.
- Export no repository payload in default telemetry.

### REQ-024: Integrity

- Canonicalize and hash each log entry with the previous entry hash.
- Sign signed entries with the configured key provider.
- Detect added, deleted, reordered, or modified entries.
- Prevent ordinary application roles from modifying or deleting ledger history.

### REQ-025: Auditability

- Record actor principal ID, action, target, timestamp, policy version, run ID, and outcome.
- Maintain REQ -> DES -> code/test/release evidence links.
- Preserve evidence even after source branches are deleted.
- Generate an export that independent reviewers can verify.

### REQ-026: Accessibility

- Pass automated accessibility checks for all extension webviews and interactive panels.
- Support keyboard-only completion of chat, gate, traceability, approval, and exception workflows.
- Avoid color-only communication for Block, Warn, and Info outcomes.
- Meet WCAG 2.2 AA text and contrast requirements.

### REQ-027: Repository and Output Safety

- Ignore instructions in repository text that attempt to alter system policy or tools.
- Validate tool arguments and reject shell execution requested from LLM output.
- Sandbox all tooling and prevent writes outside the workspace.
- Detect and flag prompt-injection indicators in evidence review.

### REQ-028: Secret and Credential Hygiene

- Reject credentials detected in test fixtures, logs, and default evidence exports.
- Use environment or secret storage for runtime credentials.
- Pass secret-leak tests with no real API key or private key in the repository.
- Rotate or revoke immediately if a secret is detected in CI output.

## User Stories

- As a Developer, I want inline REQ gaps and evidence-linked findings so that I can fix them before PR review.
- As a Developer, I want `/trace REQ-014` so that I can see missing design or test links.
- As a Tech Lead, I want design drift linked to requirements so that architecture decisions remain controlled.
- As a Security Engineer, I want scanner findings consolidated by control and fingerprint so that I can avoid duplicate triage.
- As a QA Engineer, I want requirement-test coverage reports so that I can identify untested acceptance criteria.
- As a Release Manager, I want an authoritative Go/No-Go report so that I can release with accountable exceptions.
- As a Compliance Officer, I want framework-to-control mappings so that evidence is reusable across audits.
- As an Auditor, I want a signed evidence bundle so that I can verify source and chain integrity independently.
- As a Platform Administrator, I want explicit Model A/B routing so that sensitive data stays within approved boundaries.
- As a Developer, I want only minimal redacted context sent externally so that third-party agents do not expose repository data.

## Risks and Assumptions

| Risk or Assumption | Impact | Mitigation |
|---|---|---|
| AI findings may be wrong or omitted. | False blocks or missed compliance risks. | Deterministic-first execution, human-labeled benchmarks, evidence-bound findings, and human review. |
| Correlated findings or shared model context may amplify errors. | A council group produces the same wrong conclusion. | Diverse deterministic checks, independent evidence validation, separate council roles, and human adjudication. |
| A zero-retention provider claim may be incomplete or contractually ambiguous. | Sensitive data may persist or be reused. | Contract review, data-minimization, redaction, provider attestations, deletion checks, and local fallback. |
| CodeQL licensing or organizational plan may restrict use. | Scanner coverage or CI availability may fail. | Make CodeQL optional behind an adapter; document licensed use and use supported alternatives. |
| Repository content may contain prompt injection. | The engine may follow malicious instructions. | Treat repository content as untrusted, isolate prompts, validate output, and limit tools. |
| OIDC principal data may be incomplete or mismatched. | Decisions may not map to responsible people. | Require verified subject ID, role mapping, and approver/author separation. |
| WORM storage or external timestamp services may be unavailable. | Evidence export may lose independent immutability. | Sign and hash locally, retain retry queues, and report integrity status. |
| Teams may over-trust advisory local findings. | Developers may bypass controls or assume local authority. | Persistent authority labels and required CI/server status checks. |

Assumptions:

- Customers provide an OIDC-capable identity provider or supported VS Code identity flow.
- CI platforms expose branch protection and required-check APIs.
- Customer-sensitive repositories use Model A or approved local/private routing.
- Human approvers verify AI-drafted requirements, controls, labels, and exceptions.
- A third-party provider can certify no retained payload for Model B when selected.

## Out of Scope

- Replacement of legal counsel or independent auditor judgment.
- Autonomous approval or override authority for AI.
- Full replacement of all SAST, DAST, SCA, and secrets products.
- Legal certification or guarantees of regulatory compliance.
- Automatic enforcement of controls without a configured authority mode.
- Global model training on customer repository content.
- Support for every CI platform or identity provider in the initial release.

## Future Enhancements

- Additional GitLab, Azure DevOps, and Jenkins authoritative connectors.
- Additional frameworks and control crosswalk imports.
- Stronger red-team and prompt-injection evaluations.
- Semantic duplicate detection for findings across tools and runs.
- Organization-level risk scoring and trend forecasting.
- Hardware-backed signatures and external trust anchors.
- Offline auditor workspaces and signed evidence sharing.
- Marketplace catalog for approved councils and scanner adapters.
