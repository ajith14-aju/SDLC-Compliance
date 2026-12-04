# Security & Privacy Guide

## Data Classification & Redaction

Every payload leaving the local trust boundary passes through `DataClassifier` (`public`, `internal`, `sensitive`, `unsure`) and `Redactor` (`engine/app/egress/redact.py`) before any remote model or agent call. Sensitive or unsure repositories are restricted to local/private Model A runtimes.

## Egress Settings (`sdlc.egress.thirdPartyAgents`)

| Setting | Behavior |
| --- | --- |
| `off` | Blocks all third-party agent context egress |
| `minimal` *(default)* | Sends only control IDs, severities, and redacted metadata |
| `snippetsNonSensitive` | Allows Tree-Sitter-sliced, redacted snippets for non-sensitive repos only |

## Honest Limits of the Zero-Retention Claim

- **What Model B guarantees:** The client-side proxy (`ModelBForwardProxyClient`) slices, redacts, and verifies Ed25519 signatures over TLS 1.3 mTLS, and the `StatelessModelBHost` writes zero session state, database rows, or request logs.
- **What cannot be cryptographically proven by the proxy:** Upstream commercial LLM APIs' internal zero-retention compliance is a **contractual and organizational guarantee** (`zero_retention_terms_verified`), enforced alongside Kubernetes `NetworkPolicy` egress allowlists.
- **Editor-side agents are outside Model B:** Third-party IDE agents (such as **GitHub Copilot** or **Claude Code**) operate under their own editor/provider telemetry and retention terms and are **outside** the Model B zero-retention boundary. Use `sdlc.egress.thirdPartyAgents` (`off` or `minimal`) to restrict what `council-sdlc` shares with them.

## Mode Matrix & Authority Guide

| Mode (`sdlc.engineMode`) | Where Decisions Run | Authority Label | Can Publish Blocking Gate? |
| --- | --- | --- | --- |
| `local` | Local IDE sidecar | **ADVISORY** (`local, advisory`) | **No** (never displayed as "gate passed") |
| `server` | Central self-hosted server / CI | **AUTHORITATIVE** (`server, authoritative`) | **Yes** |
| `modelB` | Stateless Model B remote host | **AUTHORITATIVE** / **ADVISORY** per server policy | **Only via CI/server gate** |
