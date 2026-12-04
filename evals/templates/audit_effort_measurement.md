# Audit-Effort Measurement Template (Section 13.1)

Use this template during quarterly/release audit dry runs to measure **manual evidence assembly hours** versus **automated Council SDLC evidence bundle generation** (`POST /v1/evidence/bundle` + `GET /v1/evidence/bundle/{id}/verify`).

## Run Metadata

| Field | Value |
| --- | --- |
| Release / Engagement ID | `eng-YYYY-QN` / `vX.Y.Z` |
| Date | `YYYY-MM-DD` |
| Assessor / Auditor | `<name>` (`principal_id`) |
| Catalog Version | `<CATALOG_VERSION>` |
| Scope (Repos / Services) | `<list>` |

## Time Comparison by Audit Activity

| Audit Activity | Manual Assembly (Hours) | Automated Bundle Generation (Hours) | Time Saved (Hours) | Reduction (%) | Notes / Bottlenecks |
| --- | ---: | ---: | ---: | ---: | --- |
| 1. Requirement-to-control traceability (`REQ -> DES -> code -> TEST`) | | | | | |
| 2. Design STRIDE & architecture decision evidence collection | | | | | |
| 3. SAST / SCA / Secret / DAST scanner SARIF aggregation & deduplication | | | | | |
| 4. Exception / override & two-person separation-of-duty verification | | | | | |
| 5. Evidence ledger integrity & Ed25519 hash-chain verification | | | | | |
| 6. Final audit package formatting & export | | | | | |
| **Total Audit Preparation Effort** | **0.0** | **0.0** | **0.0** | **0.0%** | |

## Verification Checklist

- [ ] Automated bundle verified with `GET /v1/evidence/bundle/{bundle_id}/verify` (`valid: true`).
- [ ] All waived controls have non-expired exceptions with `approver_id != author_id`.
- [ ] Manual baseline timing captured from at least one pre-automation or shadow-audit cycle.
- [ ] Results recorded in `evals/reports/` without fabricating target savings prior to measurement.
