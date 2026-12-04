# Model A Production Deployment Notes

1. **Secrets & Signing (`Vault` / KMS):** Never use the `vault` `dev` profile in production. Configure Vault HA with TLS, OIDC/Kubernetes auth, and Vault Transit Ed25519 keys (`VaultTransitSigner`) for ledger signing.
2. **MinIO Object Lock (WORM):** Create the evidence bucket with `--with-lock` (`mc mb --with-lock local/sdlc-evidence`) and enable Compliance retention mode so evidence bundles cannot be deleted or overwritten before the retention window expires.
3. **PostgreSQL + pgvector:** Enable TLS (`sslmode=require`), automated encrypted backups, and Alembic migrations before rolling out new engine replicas.
4. **Air-Gapped Ollama:** Pre-pull and digest-pin approved model weights into the internal registry/volume; disable outbound internet access from the `ollama` and `engine` network namespaces.
5. **Self-Hosted Langfuse:** Restrict Langfuse UI/API to internal VPN/SSO and retain only structured prompt/output metadata aligned with your data-retention policy.
