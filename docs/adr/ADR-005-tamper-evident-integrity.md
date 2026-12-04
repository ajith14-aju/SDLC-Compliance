# ADR-005: Evidence Hash Chain, Signatures, Storage, and Anchoring

- Status: Accepted
- Date: 2026-12-02
- Deciders: Principal Architect, Security, Compliance
- Technical Story: REQ-008, REQ-024, REQ-025

## Context

Audit evidence must be exportable and independently verifiable. History must not be
mutated. Tier 0 needs a demo implementation, while production requires key custody and
object immutability.

## Options Considered

1. Database timestamps and application audit rows.
2. Append-only JSONL plus weak local timestamp.
3. RFC 8785 canonical JSON, SHA-256, Ed25519, hash-chained signed entries.
4. Option 3 plus Vault Transit/KMS, Object Lock, and external anchoring.

## Decision

Adopt option 4.

- Integrity: canonicalize the entry body with RFC 8785/JCS, calculate
  `SHA-256(previous_hash_bytes || canonical_entry_body)`, and sign the digest with
  Ed25519. Entries include sequence, timestamp, actor, payload, reasoning, previous hash,
  hash, signature, and key ID. Verifiers validate the full chain, signatures, sequence,
  and canonical representation, including entries outside a requested display range.
- Immutability: Tier 0 uses append-only JSONL with locally sealed segments and a local
  timestamp log; both are `NOT FOR PRODUCTION` and are not independently immutable.
  Tier 1 uses MinIO Object Lock and Tier 2 uses S3 Object Lock in compliance mode.
  Object Lock buckets and retention policies must be configured by deployment.
- Key custody: Tier 0 uses `LocalDevSigner`, labeled `NOT FOR PRODUCTION`; production
  signing uses Vault Transit or an approved KMS/HSM implementation. Key IDs are recorded
  per entry and verification supports retained public keys for rotation.
- Tier 2 uses approved HSM/KMS signing, S3 Object Lock compliance mode or equivalent,
  tested restore, and an external timestamp.
- Prefer RFC 3161 for a trusted time assertion. The RFC 3161 adapter persists and verifies
  tokens through an injected client; deployments must provide a client that validates
  token signatures, certificate chains, and message imprints. Use Sigstore Rekor as an
  additional independent anchor only after its retention and disclosure requirements
  are approved.
- Define an emergency break-glass procedure that creates a signed, reasoned event rather
  than rewriting history.

The `LedgerSink` interface standardizes `append` and `verify`. Storage implementations
provide sealing where supported; deployment adapters are responsible for export/restore.
No ordinary application role SHALL update or delete history.
The verifier CLI accepts `sdlc-ledger verify --from N --to M`; range verification still
checks the complete chain and any configured anchors. Low-level council recording captures
actions and reasoning. High-level recording captures final decisions and consolidated
reasoning. Every decision records model version, prompt hash, tool versions, and input
hashes.

Confidentiality is a separate control: this decision does not encrypt ledger data at rest.
Storage encryption must be configured and assessed independently; encryption does not
replace hash-chain integrity, signatures, or immutable retention.

## Consequences

- Positive: Independent tools can verify canonical bytes, chain links, and signatures.
- Positive: Object Lock and external anchoring materially improve immutability.
- Negative: Key rotation, canonical JSON, and S3 compliance settings require operations.
- Mitigation: Test cross-library canonicalization and a full export/restore/verify workflow.
- Negative: Tier 0 local anchors cannot establish an external trust root and local file
  permissions are not WORM guarantees.
- Negative: RFC 3161 and Object Lock integrations require deployment-provided services
  and configuration; unit tests do not establish live service availability.

