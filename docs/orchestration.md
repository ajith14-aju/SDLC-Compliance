# Layer 1: Orchestration Agent

**@design DES-07**

The orchestration agent accepts validated events, applies deterministic YAML routing,
invokes stateless specialist council interfaces, validates their reports, and returns a
bounded result. It never gives a council direct access to central-memory writers.

## Event and routing

`Event` accepts `commit`, `pull_request`, `tag`, `pipeline_run`,
`requirement_changed`, `design_changed`, and `manual_request`. Every event requires a
stable `request_id`; that Request ID is also the idempotency key. Reusing the ID with
a different event payload is rejected.

[orchestration.yaml](../engine/app/resources/orchestration.yaml) is the routing
source of truth. Rules are ordered from specific to fallback:

| Trigger | Tier | Routing |
|---|---|---|
| Commit | Fast | `fast_scanners` and `light_check` |
| PR to `main`/`master` | Full | Requirements, Design, Development, Testing, Security, CI/CD, Release |
| Release candidate | Full | Full release-candidate council set |
| Audit request | Full | Full lifecycle councils plus Audit |
| Requirement/design changes | Full | Relevant lifecycle councils |
| Other PR, tag, pipeline, or manual request | Full | Configured fallback lifecycle councils |

Change route ordering or stage-to-council assignments in YAML; routing code remains
unchanged. Startup validation rejects unknown event types, stages without councils,
and rules that select no councils.

## Severity, budgets, and stop behavior

The deterministic classifier selects the highest severity declared by validated
findings or the event's conservative severity hint. Default debate limits are low: 2,
medium: 3, high: 5, and critical: up to the hard ceiling of 8 rounds. Critical severity
always requires human review. All round, token, elapsed-time, retry, and backoff
values are configurable in the same YAML file.

Execution stops on convergence (a complete round produces no new finding), token
budget, time budget, severity round limit, or the hard ceiling. Token and time
budgets are checked between council invocations and rounds; individual council
implementations must honor the supplied deadline and remaining-token allowance.
Partial stops preserve validated findings, mark the result partial, and route an open
item to a human. Council-proposed open items are always marked for human review.

An edge case is submitted to the injected deep-reasoning interface at most once per
orchestration run; the Request ID is also the model provider's idempotency key across
worker retries. The resulting reason, guidance, council ID, timestamp, and evidence
citations are schema-validated, included in the result, and logged only after the
result validates. Guidance is advisory and cannot create or change a gate decision.

| Unplanned edge-case route | Required flow |
|---|---|
| Unplanned edge case -> local orchestrator -> high-level orchestrator -> deep-reasoning escalation | The local Security Council returns a cited `edge_case` in its validated report. The high-level `OrchestrationEngine` submits it to the injected deep-reasoning interface at most once per request; the guidance remains advisory and cannot alter the deterministic scanner or policy decision. |

## Report validation and persistence

Every council result is parsed against the Pydantic `CouncilReport` schema before it
is used. Every finding must include at least one typed evidence citation; file-line
citations must include both a path and a positive line. Conflicting reuse of a finding
or open-item ID is rejected. The complete result is validated before `Store` writes
the result or escalation records.

Security council findings require `control_id`, `severity`, either `file` plus `line`
or a `REQ-###`, `evidence_ref`, `explanation`, `suggested_fix`, and `confidence` in the
0-to-1 range. The council adapter validates controls against the loaded catalog and
requires evidence and severity to match the deterministic scanner result. Unmapped,
locationless, invalid scanner reports, or omitted council findings are retained as
human-routed open items instead of being silently dropped. Schema-invalid or
unverifiable council output is rejected. Security explanations and fixes are advisory;
they never modify the scanner/policy gate decision.

`Council`, `DeepReasoningModel`, `Store`, `Queue`, and `Clock` are protocols so tests
can inject fakes and deployments can substitute adapters.

## Reusable council interaction strategies

`engine/app/councils/` provides `BaseCouncil`, `CollaborativeCouncil`,
`CompetitiveCouncil`, and `HybridCouncil`. A council receives a `CouncilTask`, a
`CouncilBlackboard` bound to the same council ID, configured worker agents, and optional
stop-rule hooks. The base runtime checks deterministic rules first and escalates
unresolved work to the configured structured LLM workers. Council results are always
labelled advisory and are not gate decisions.

Collaborative agents analyze the same task in parallel, post privately, critique peer
outputs, retain trade-offs and rejected alternatives, and vote. For factual questions,
validated deterministic tool evidence takes precedence over votes; conflicting tool
facts require human review. Competitive councils run an orchestrator-scoped Blue
producer and Red challenger and preserve findings and counter-findings. The hybrid
LangGraph runs analysis, challenge, patch, and repeated rounds until the quality bar,
token budget, or configured round ceiling; incomplete work is routed to a human.

Worker responses use strict Pydantic schemas. Repository and external content is
serialized as a quoted `UNTRUSTED_DATA` JSON block, separate from instructions and
structured peer context. Per-agent model aliases and prompt variants are loaded from
[councils.yaml](../engine/app/resources/councils.yaml). The local session recorder keeps
typed action and decision records and can forward them to a local signed-ledger sink.
`ScriptedFakeLLM` supplies deterministic per-agent responses for strategy tests.

These reusable strategies use a typed `CouncilTask`/`CouncilOutcome` contract. The
existing `OrchestrationEngine` still accepts `CouncilRunContext`/`CouncilReport`;
registration requires an explicit domain adapter that maps task inputs and validates
the report rather than silently coercing outcomes.

`ScannerSecurityCouncil` is that adapter for the Security Council. It runs the
deterministic Step 10 scanner/policy preflight before invoking the configured
`BaseCouncil`, `CollaborativeCouncil`, `CompetitiveCouncil`, or `HybridCouncil`
strategy. Scanner findings are passed to workers as quoted untrusted data and as
separate verified evidence references. The adapter returns only catalog-mapped,
evidence-matched findings in the required structured contract.

| Tier | Store | Queue | Status |
|---|---|---|---|
| Tier 0 | SQLite job/result store | In-process delayed queue | Implemented; **NOT FOR PRODUCTION** |
| Tier 1 | PostgreSQL adapter for `Store` | Redis/Arq adapter for `Queue` | Interface target; adapter and deployment configuration remain to be implemented |

The Tier 0 queue is volatile. Call `Worker.recover()` on startup to requeue persisted
pending or interrupted jobs; run a single worker process against the Tier 0 store.
Retries use exponential backoff and persist only the error category, not raw
exception text. Duplicate queue messages are safe because the store atomically
claims jobs. A completed Request ID returns its stored result without re-running
councils.

The orchestration engine does not itself publish to a ledger, commit central blackboard
versions, or perform policy adjudication. Those remain separate interfaces and validated
downstream layers.
