# Council SDLC

IDE governance client for the **Council SDLC Governance Engine**. Provides inline findings, traceability, `@sdlc` chat assistance, MCP/Agent tools, and Go/No-Go readiness views while keeping all governance decisions in the engine.

> **Authority Notice:** Local/editor runs are **ADVISORY** and never replace server/CI **AUTHORITATIVE** branch gates.

## Features

- **`@sdlc` Chat Participant**: `/requirements`, `/design`, `/review`, `/security`, `/trace`, `/gate`, `/exception`, `/release`, `/audit`, `/explain`.
- **Inline Governance Feedback**: Diagnostics, CodeActions (diff-previewed fixes, false-positive feedback, exception requests), Hover control details, CodeLens traceability, and offline SARIF import.
- **Activity-Bar Governance Views**: Gate Status, Findings, Traceability Graph, Exceptions, and Councils Activity.
- **Agent & MCP Tooling**: Exposes read-only governance tools (`sdlc_check_file`, `sdlc_get_gate_status`, `sdlc_trace_requirement`, `sdlc_find_requirement`, `sdlc_explain_control`) plus human-confirmed `sdlc_request_exception`.

## Screenshots

- ![Gate Status and Findings TreeView](docs/screenshots/gate-status-placeholder.png) *(Placeholder: Gate Status & Findings sidebar)*
- ![Go/No-Go Report & Ledger Verifier](docs/screenshots/gonogo-webview-placeholder.png) *(Placeholder: Go/No-Go & Evidence Ledger Webview)*
- ![Chat Participant @sdlc](docs/screenshots/chat-participant-placeholder.png) *(Placeholder: `@sdlc /gate` in VS Code Chat)*

## Extension Settings

- `sdlc.engineMode`: `local` (advisory sidecar), `server` (authoritative), or `modelB` (zero-retention remote host).
- `sdlc.engineUrl`: Remote engine URL for `server` / `modelB`.
- `sdlc.egress.thirdPartyAgents`: `off`, `minimal` (default), or `snippetsNonSensitive`.
- `sdlc.enforcement.onSave`: `off` or `fast`.
- `sdlc.catalog.path`: Path to versioned control catalog.

## Air-Gapped / Offline Installation

Use the offline `.vsix` bundle (`council-sdlc-offline-<version>.vsix`), which embeds the Python engine sidecar and control catalog for Model A air-gapped environments.
