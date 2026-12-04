# Changelog

All notable changes to the **Council SDLC** VS Code extension are documented in this file.

## [0.1.0] - 2026-12-03

### Added
- Initial release of `council-sdlc` IDE governance client.
- `@sdlc` Chat Participant with `/requirements`, `/design`, `/review`, `/security`, `/trace`, `/gate`, `/exception`, `/release`, `/audit`, and `/explain`.
- Language Model Tools (`sdlc_check_file`, `sdlc_get_gate_status`, `sdlc_trace_requirement`, `sdlc_find_requirement`, `sdlc_explain_control`, `sdlc_request_exception`) and MCP Server Definition Provider.
- Inline diagnostics, CodeActions, HoverProvider, CodeLens traceability markers, and offline SARIF import.
- Activity-bar views (Gate Status, Findings, Traceability, Exceptions, Councils Activity) and Go/No-Go, Traceability Matrix, Evidence Bundle Ledger Verifier, and Control Catalog webviews.
- Git workflow integration, advisory/authoritative status bar, and SecretStorage authentication.
- Offline `.vsix` packaging support bundling the engine sidecar for air-gapped Model A environments.
