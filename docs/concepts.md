# Core Concepts

## Specialist Councils

The engine routes governance work to eight specialist councils: **Requirements**, **Design**, **Development**, **Testing**, **Security**, **CI/CD**, **Release**, and **Audit**. Councils run **deterministic checks first** (scanners, AST/diff checks, OPA/Rego) before invoking bounded LLM debate.

## Blackboards & Validated Writes

Councils coordinate on an isolated **blackboard** (`engine/app/memory/blackboard.py`) and **never write central memory directly**. Every candidate state update must pass schema validation and evidence checks (`ValidatedWrite`) before being committed by the central update agent.

## Control Catalog

Controls live in `catalog/` (e.g., `CTRL-CUSTOM-006`, `CTRL-ASVS-001`, `CTRL-SSDF-004`, `CTRL-SOC2-004`) and are validated against `catalog/schema/control.schema.json` using `sdlc-catalog validate`. Catalog edits in the VS Code extension are read-only and must go through reviewed PRs.

## Enforcement Levels

| Level | Behavior in Local Mode | Behavior in Server / CI Mode |
| --- | --- | --- |
| `block` | Shown as Error diagnostic (`advisory`) | Fails required status check (`authoritative`) |
| `warn` | Shown as Warning diagnostic | Surfaces warning in PR check |
| `info` | Shown as Information diagnostic | Recorded in evidence bundle |
| `off` | Control disabled by policy | Control skipped |

## Exceptions & Separation of Duty

Overrides require a **reason**, **expiry** (bounded by policy), and a **verified approver principal ID** distinct from the work author (`approver_id != author_id`). Bots, service accounts, and email-string identities are rejected.

## Evidence Bundles & Ledger

All gate decisions, findings, and exceptions are recorded in an **append-only, RFC 8785 canonical JSON, SHA-256 hash-chained, Ed25519-signed ledger**. Evidence bundles can be exported and verified offline.
