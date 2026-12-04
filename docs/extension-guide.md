# Extension Guide (`council-sdlc`)

## `@sdlc` Chat Participant Commands

| Command | Purpose |
| --- | --- |
| `/requirements` | Analyze current/selected requirement for ambiguity, NFRs, and acceptance criteria |
| `/design` | Run STRIDE and catalog checklist review on the open design doc |
| `/review` | Review current diff or selection with the Development / Code Review Council |
| `/security` | Summarize consolidated security findings for the workspace |
| `/trace` | Show `REQ -> DES -> code -> TEST -> release` traceability chain |
| `/gate` | Show current gate status and unmet controls for branch/PR |
| `/exception` | Start the human-confirmed override request flow (reason, expiry, approver) |
| `/release` | Render Go / No-Go readiness summary |
| `/audit` | Generate or verify an evidence bundle |
| `/explain` | Explain a control ID or finding in plain language |

## Activity-Bar Views & Webviews

- **Gate Status**: Stage tree (`Requirements -> Design -> Code -> Test & Security -> CI/CD -> Release`) with pass/warn/block icons.
- **Findings**: Filterable/searchable findings grouped by stage, control, or severity.
- **Traceability**: `REQ -> DES -> code -> TEST -> scan -> release` tree and interactive matrix webview (sortable, CSV export).
- **Exceptions**: Active, expiring soon, and expired overrides with approver and reason.
- **Councils Activity**: Live council runs, round counters, budget usage, and escalations.
- **Webviews**: Go / No-Go report (Markdown/PDF export), Evidence Bundle Viewer (with **Verify ledger**), and read-only Control Catalog Browser.

## Agent-Mode Tools (`vscode.lm.registerTool`)

- `sdlc_check_file(path)` — Fast findings for a file or diff.
- `sdlc_get_gate_status(ref)` — Gate status and unmet controls.
- `sdlc_trace_requirement(reqId)` — Traceability chain lookup.
- `sdlc_find_requirement(query)` — Search requirements by text.
- `sdlc_explain_control(controlId)` — Plain-language control explanation.
- `sdlc_request_exception(...)` — Opens the human confirmation UI; **never auto-approves**.

## MCP Server Setup

The engine provides a read-only MCP server (`stdio` and streamable HTTP at `/mcp`) registered via VS Code's `mcpServerDefinitionProviders`, instructing agents to cite exact control IDs (`CTRL-*`) and evidence hashes (`sha256:*`).

For full configuration options, see the generated [Settings Reference](reference/settings.md).
