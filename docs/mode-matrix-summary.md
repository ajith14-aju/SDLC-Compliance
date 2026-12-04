# One-Page Mode Matrix Summary

| Item | Mode 1 - Local sidecar | Mode 2 - CI runner (MVP) | Mode 3 - Server/Model A | Mode 4 - Managed/Model B |
|---|---|---|---|---|
| Runs where | Developer machine | GitHub Actions/CI job | Customer company server | Client server + forward proxy; hosted host computes |
| Reachability | VS Code loopback only | Outbound CI; no inbound | Inbound HTTPS/App webhook + CI/extension | Client proxy boundary; host through approved proxy |
| Secrets/permissions | Workspace trust; local credentials | GitHub OIDC/secrets; contents read, checks/status write | OIDC, App private key, webhook secret; least-privilege App | Client OIDC/tokens; proxy credentials; no host credentials in PR/workspace |
| Storage | Local result only | CI artifacts + authoritative ledger | Company ledger/WORM | Client ledger; host retains nothing |
| Authority label | `ADVISORY - NOT THE GATE` | `AUTHORITATIVE - CI GATE` | `AUTHORITATIVE - SERVER GATE` | `AUTHORITATIVE - SERVER GATE` |
| PR secret | Local gitleaks finding; developer only | Required check fails; merge blocked | Required check fails; merge blocked | Client signed run fails check; merge blocked |
| Failure | Fail open for merge; show inconclusive warning | Release/security fail closed; Warn/Info fail per policy | Release/security fail closed; stale/invalid = blocked | Release/security fail closed at client; host/proxy outage = blocked |
| Break-glass | None | Signed reason/expiry/independent approver | Signed reason/expiry/independent approver | Signed client reason/expiry/independent approver |

**MVP:** Mode 2. No inbound endpoint and native required-check branch protection make
GitHub Actions reusable workflows the lowest-operational-risk gate. Mode 3 is the
enterprise webhook/App target.

**Authority:** Only CI/server engine runs publish Block. The extension and local
findings never block merge. An authoritative result wins any differing local result.

**Labels:** `ADVISORY - NOT THE GATE`;
`AUTHORITATIVE - CI GATE`; `AUTHORITATIVE - SERVER GATE`;
`AUTHORITY UNKNOWN - NO DECISION`; `NOT FOR PRODUCTION`.
