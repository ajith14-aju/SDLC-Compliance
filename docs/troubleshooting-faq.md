# Troubleshooting & FAQ

## Common Issues

### 1. Extension shows "Restricted Mode"
- **Cause:** The workspace is untrusted (`vscode.workspace.isTrusted === false`).
- **Fix:** Trust the workspace in VS Code (`Workspaces: Manage Workspace Trust`). In untrusted workspaces, `council-sdlc` never spawns a sidecar or makes network calls.

### 2. Local Engine Sidecar Fails Health Check
- **Fix:** Verify Python 3.12+ and `engine[test]` dependencies are installed, then run **SDLC: Restart Engine Connection** (`council-sdlc.restartEngine`). Check the **Council SDLC** Output channel for startup logs.

### 3. HTTP `401 AUTH_TOKEN_EXPIRED` or `AUTH_MTLS_UNTRUSTED_PROXY`
- **Cause:** Bearer token expired (`token_expires_at <= now`) or `X-Client-Cert-*` headers were sent in server/CI mode without `X-Proxy-Attestation`.
- **Fix:** Re-authenticate via **SDLC: Sign In** (`council-sdlc.signIn`) or verify TLS-terminating proxy attestation configuration.

### 4. Exception Rejected with Self-Approval Error
- **Cause:** Policy enforces two-person separation of duty on verified principal IDs (`approver_id != author_id`). Bots, service accounts, and email-string identities are rejected.
- **Fix:** Select a different human approver with `approval:write` permission.

## FAQ

- **Can local IDE checks override a failing CI gate?** No. Local checks are **ADVISORY**; only CI/server runs are **AUTHORITATIVE**.
- **Can I edit the control catalog from the VS Code extension?** No. The Catalog Browser is read-only; catalog changes must go through reviewed PRs.
- **Does Model B cover GitHub Copilot or Claude Code?** No. Only `council-sdlc`'s `ModelBForwardProxyClient` and `StatelessModelBHost` operate under Model B; third-party IDE agents are governed by `sdlc.egress.thirdPartyAgents`.
