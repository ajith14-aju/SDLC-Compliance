# Auditor Guide

Auditors can independently verify every evidence bundle and the underlying hash-chained Ed25519 ledger without trusting the IDE or running live LLM calls.

## 1. Verify the Append-Only Ledger CLI

Run `sdlc-ledger verify` against the exported or local JSONL ledger and its rotation keyring:

```bash
sdlc-ledger verify --ledger .sdlc/ledger.jsonl --keyring .sdlc/signing-key.keyring.json
```

The verifier checks:
1. Monotonic sequence numbers starting from `1` with zero gaps.
2. `prev_entry_sha256` linkage across every consecutive entry.
3. RFC 8785 canonical JSON SHA-256 digest matching `entry_sha256`.
4. Valid Ed25519 signature (`signature_base64`) against `signer_key_id` in the keyring.

## 2. Verify an Evidence Bundle via API or Webview

- **In VS Code:** Open **SDLC Governance -> Evidence Bundle Viewer** and click **Verify ledger**.
- **Via REST API:**
  ```bash
  curl -fsS -H "Authorization: Bearer $SDLC_TOKEN" \
    "https://<engine-host>/v1/evidence/bundle/<bundle_id>/verify"
  ```
  Confirm `"valid": true` and verify that any waived controls list non-expired exceptions with `approver_id != author_id`.

## 3. Verify WORM Storage (Model A)

Confirm MinIO Object Lock Compliance retention is active on the evidence bucket:

```bash
mc stat --recursive local/sdlc-evidence
```
