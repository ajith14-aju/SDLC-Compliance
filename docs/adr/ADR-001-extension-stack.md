# ADR-001: VS Code Extension Stack and Agent Integration

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Product, Platform
- Technical Story: REQ-013

## Context

The extension must provide chat, agent-tool access, MCP interoperability, diagnostics,
traceability views, and command/webview workflows. VS Code now marks Chat Participants
as deprecated for new Copilot integrations. A project-specific participant can remain
available for Local harness compatibility, but it must not be the only or preferred
integration path.

## Options Considered

1. Chat Participant API plus bespoke participant routing.
2. MCP tools, agent plugins, native commands, and VS Code webviews.
3. A standalone web application embedded in VS Code.
4. Chat Participant as compatibility-only plus MCP/tools/views.

## Decision

Adopt option 4.

- Use TypeScript, strict compiler settings, esbuild, Vitest, and `@vscode/test-*`.
- Use `DiagnosticCollection`, CodeActions, CodeLens, hovers, status items, and Webviews.
- Use Vite for Webview bundles; do not add a second UI framework beyond one chosen for
  consistency.
- Implement Language Model Tools for live editor-context operations and MCP tools for
  engine operations reusable outside VS Code.
- Package MCP tooling as native configuration or an agent plugin where cross-client reuse
  is required.
- Treat Chat Participant support as compatibility-only and do not put authority or policy
  logic in it.
- Set the minimum VS Code engine baseline to `^1.101.0`, and pin the API set used in
  package.json and CI. Verify the final extension against the pinned Stable release.

Minimum API availability:

- Language Model Tools: available in VS Code 1.95.0 and later.
- MCP server definition provider: available in VS Code 1.101.0 and later.
- Chat Participant APIs: remain available for Local harness compatibility, but are not
  suitable for new Copilot integrations.
- MCP Apps remain experimental; do not make core gate or approval workflows depend on them.

Official references:

- https://code.visualstudio.com/api/extension-guides/ai/tools
- https://code.visualstudio.com/api/extension-guides/ai/mcp
- https://code.visualstudio.com/api/extension-guides/ai/chat
- https://code.visualstudio.com/api/references/vscode-api

## Consequences

- Positive: The product follows current VS Code integration guidance and remains reusable
  through MCP.
- Positive: The engine remains the sole decision authority.
- Negative: Chat slash commands require compatibility handling and may diverge from the
  native Copilot chat agent experience.
- Mitigation: Route both participant and MCP calls to the same typed engine API.

