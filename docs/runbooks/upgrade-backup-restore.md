# Upgrade, Migration, Backup & Restore Runbook

## 1. Engine Upgrade & Schema Migration

1. **Pre-flight backup:** Take a PostgreSQL snapshot before running any Alembic migration (see Section 2).
2. **Verify new image & SBOM:**
   ```bash
   cosign verify ghcr.io/<org>/sdlc-governance-engine:<tag> \
     --certificate-identity-regexp="https://github.com/<org>/.*" \
     --certificate-oidc-issuer="https://token.actions.githubusercontent.com"
   ```
3. **Run Alembic migrations (maintenance window or backward-compatible rollout):**
   ```bash
   cd engine
   alembic upgrade head
   ```
4. **Roll out new Helm/Compose deployment and verify health & metrics:**
   ```bash
   curl -fsS http://127.0.0.1:8000/v1/health
   curl -fsS http://127.0.0.1:8000/metrics | grep sdlc_ledger_verification_failures_total
   ```
5. **Rollback:** If health checks fail, roll back the deployment tag (`helm rollback sdlc-governance <rev>`). Never downgrade an append-only ledger table or delete ledger rows.

---

## 2. PostgreSQL Backup & Restore

### Backup (Custom Format, Compressed)

```bash
pg_dump \
  --format=custom \
  --no-owner \
  --no-privileges \
  --host="$PGHOST" \
  --username="$PGUSER" \
  --dbname="$PGDATABASE" \
  --file="sdlc-backup-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

### Restore into Clean Target Database

```bash
createdb "$PGDATABASE_RESTORE"
pg_restore \
  --exit-on-error \
  --no-owner \
  --no-privileges \
  --dbname="$PGDATABASE_RESTORE" \
  "sdlc-backup-<timestamp>.dump"
```

---

## 3. Post-Restore Ledger & Evidence Verification (Mandatory)

After **every** restore or migration, verify the cryptographic hash chain and Ed25519 signatures before re-enabling authoritative CI gates:

1. **Verify Tier 0 JSONL ledger (if used):**
   ```bash
   sdlc-ledger verify --ledger .sdlc/ledger.jsonl
   ```
2. **Verify evidence bundles via the Engine API:**
   ```bash
   curl -fsS -H "Authorization: Bearer $SDLC_TOKEN" \
     "https://<engine-host>/v1/evidence/bundle/<bundle_id>/verify"
   ```
   Confirm `"valid": true` and `"verified_count"` matches the expected event count.
3. **Verify MinIO Object Lock (Model A WORM storage):**
   ```bash
   mc stat --recursive local/sdlc-evidence
   ```
4. **Confirm zero ledger alerts:** Ensure `sdlc_ledger_verification_failures_total == 0` on `/metrics`.
