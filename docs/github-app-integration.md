# Server-Side GitHub App Integration

**@design DES-11** · **@req REQ-031**

This integration is for Model A's company server and Model B's client-owned
forward-proxy boundary. A webhook only supplies a verified event to the configured
Step 6 `Worker`; the engine, policy, gate, and ledger remain authoritative.

## Ingress

Mount `create_github_webhook_router` through `create_app` with a configured
`GitHubAppWebhookVerifier`, `SQLAlchemyGitHubWebhookInbox`, and the Step 6 worker.
The endpoint:

1. Enforces the configured body-size limit while streaming.
2. Verifies `X-Hub-Signature-256` over the raw body before JSON parsing.
3. Maps only validated routing fields from commit/push, pull-request, tag, and
   workflow-run deliveries into the orchestration `Event` contract.
4. Stores the delivery ID, raw-body SHA-256, normalized event, and processing state.
   The raw webhook body is not persisted.
5. Dispatches once by delivery ID and uses the same event request ID for safe
   orchestrator retries. Changed content under a prior delivery ID is rejected.
   A processing claim can be recovered after its bounded lease expires.

Use Alembic migration `0004_github_webhook_inbox` on PostgreSQL. The SQLite schema
helper and `InMemoryWebhookInbox` are **NOT FOR PRODUCTION**. Grant the application
database role membership in `sdlc_github_webhook_writer`; the migration deliberately
does not grant these privileges to `PUBLIC`.

## GitHub App credentials and publication

Inject the App ID, RSA private key bytes from a KMS/secret manager, and a trusted
repository-to-installation resolver into `GitHubAppInstallationTokenProvider`. It
mints short-lived RS256 App JWTs, exchanges them for installation tokens, and caches
tokens in process memory until shortly before expiry. The implementation never writes
the private key or token to disk or logs them. The requested installation permissions
are `checks: write`, `pull_requests: write`, and `issues: write` for optional PR
comments. Remove comment publication and its permission if the deployment does not
need it.

`GitHubAppPublisher` takes the server's `GateTransitionReport`, sends a minimal
projection through `EgressGate`, then creates the required Check Run and optional
summary-only PR comment. The authoritative gate API invokes it only when its trusted
run resolver supplies the repository, head SHA, and optional PR number. If egress
denies the payload or publication fails, the API reports an error and does not return
a successful publication response. Configure branch protection to require the exact
check name `SDLC Governance / sdlc-check`. Store the webhook secret and App key
outside source control, rotate them through the organization's secret-management
procedure, and use a dedicated least-privilege App installation.

The webhook route does not accept client-supplied results and does not itself
synthesize a check decision. Server gate reports carry the distinct label
`AUTHORITATIVE - SERVER GATE`; CI reports retain `AUTHORITATIVE - CI GATE`.

## Model boundaries

- **Model A:** App credentials, webhook verifier, gate, ledger, and publisher stay on
  the company server.
- **Model B:** Those components stay at the client boundary. Only classifier- and
  egress-approved council slices may reach the stateless host. GitHub credentials and
  raw webhook events are never sent to that host.
- The Model B zero-retention statement remains a claim until independently audited;
  it does not cover GitHub or editor-side agents.

The recorded tests use synthetic webhook bodies and an ephemeral RSA key generated in
memory. They do not require network access or commit credentials.
