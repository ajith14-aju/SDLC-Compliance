# Administrator Guide

## Deployment Models

### Model A (Self-Hosted / Air-Gapped)
Deploy the full self-hosted stack using [infra/docker-compose.yml](file:///c:/Users/ajith/OneDrive/Desktop/SDLC%20compliance/infra/docker-compose.yml) (`engine`, `postgres` + `pgvector`, `redis`, `minio`, `opa`, `ollama`, `langfuse`, and `vault` in dev profile). See [Model A Production Notes](../infra/docs/model-a-production.md).

### Model B (Stateless Remote Host + Client Redaction Proxy)
Deploy the stateless host Helm chart in `infra/helm-model-b/` with zero persistent volumes, memory-only `emptyDir`, `cert-manager` / `step-ca` TLS 1.3 mTLS, and strict `NetworkPolicy` egress allowlisting.

## Key Management & Retention

- **Signing Keys:** Tier 0 uses `LocalDevSigner` (`NOT FOR PRODUCTION`). Tier 1+ uses `VaultTransitSigner` (HashiCorp Vault Transit Ed25519) or KMS with public-key keyring rotation (`public_key_for(key_id)`).
- **Evidence Retention:** Configure MinIO Object Lock in Compliance mode (`mc mb --with-lock`) and encrypted PostgreSQL backups. See the [Upgrade, Backup & Restore Runbook](runbooks/upgrade-backup-restore.md).

## Authoring Controls in the Catalog

1. Add or edit YAML controls under `catalog/controls/` (or `catalog/draft/` for draft rules) matching `catalog/schema/control.schema.json`.
2. Validate locally before opening a PR:
   ```bash
   sdlc-catalog validate --catalog-root catalog
   conftest test --policy policies/catalog/draft catalog/draft
   ```

## Adding a Connector

Implement the connector interface in `engine/app/connectors/base.py` (following `github_app.py`, `gitlab.py`, `azure_devops.py`, `jenkins.py`), verify webhook HMAC signatures and replay protection (`SQLAlchemyGitHubWebhookInbox`), and register tests in `engine/tests/`.

## Adding a Council

1. Create a module under `engine/app/councils/<name>/` using `AgentOutput` / `CouncilOutcome` contracts from `engine/app/councils/contracts.py`.
2. Run deterministic checks first; never import memory writers directly (`ValidatedWrite` only).
3. Register the route in `engine/resources/councils.yaml` and `engine/resources/orchestration.yaml`, and add eval cases under `evals/corpora/`.
