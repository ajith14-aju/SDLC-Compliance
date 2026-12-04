# SDLC Governance Evaluations (Section 13.1)

This directory contains the offline evaluation harness, seeded corpora, local DAST targets, `promptfoo` configuration, baseline reports, and audit-effort measurement template for the Council SDLC Governance system.

## Directory Layout

- `corpora/` — Ground-truth labeled evaluation datasets:
  - `prs.json`: 30 bad PRs (`hardcoded_secret`, `sql_injection`, `gpl_import`, `missing_tests`, `weakened_auth`) + 6 clean PRs.
  - `requirements.json`: 20 flawed requirements (`vague_terms`, `conflicting_requirements`, `missing_acceptance_criteria`) + 4 clean requirements.
  - `designs.json`: 10 flawed designs (`unmitigated_stride`, `missing_authz_boundary`, `over_engineered_complexity`, `requirement_drift`) + 2 clean designs.
- `targets/` — Local-only DAST targets (`docker-compose.yml` + `dast-allowlist.yaml`) for OWASP Juice Shop, OWASP WebGoat, and OWASP Benchmark.
- `runner.py` — Executes engine analyzers and computes precision/FPR, recall/FNR, gate accuracy, latency, token/compute cost, and judge disagreement rate.
- `reporter.py` & `cli.py` — Generates Markdown + JSON reports and checks regressions against `baselines/baseline.json`.
- `promptfoo.yaml` & `promptfoo_provider.py` — `promptfoo` integration running against the `dev` split only.
- `baselines/` — Measured baseline (`baseline.json`, `baseline.md`).
- `templates/audit_effort_measurement.md` — Template for comparing manual audit evidence assembly hours vs automated bundle generation.

## Running Evaluations

```bash
# Run pytest eval suite
python -m pytest evals -v

# Generate latest Markdown + JSON report
python -m evals.cli run

# Record or refresh measured baseline
python -m evals.cli baseline

# Compare current run against baseline (exits 1 on regression)
python -m evals.cli compare --baseline evals/baselines/baseline.json --fail-on-regression
```

To run `promptfoo` locally (dev split only):

```bash
npx promptfoo eval -c evals/promptfoo.yaml
```

To start the local DAST targets (bound strictly to `127.0.0.1`):

```bash
docker compose -f evals/targets/docker-compose.yml up -d
```

> **Security rule:** DAST scanners must only target `127.0.0.1` services listed in `evals/targets/dast-allowlist.yaml`.

## How to Add Cases

1. Choose the appropriate corpus file (`evals/corpora/prs.json`, `requirements.json`, or `designs.json`).
2. Add an entry with:
   - Unique `id` (`PR-###`, `REQ-EVAL-###`, or `DES-EVAL-###`).
   - `split`: `"dev"` or `"holdout"`. **Never** use `"holdout"` items to tune prompts or add them to `promptfoo.yaml` — `evals/test_evals.py` enforces this isolation.
   - `source`: `"hand_written"`, `"real_world_cve"`, or `"ai_drafted"`. Set `ai_generated: true` if AI-drafted, otherwise `false`.
   - `human_reviewed: true` and `reviewers`: list of human reviewer IDs (use two reviewers on at least a 25% sample).
   - `expected_control_ids` (from `catalog/`) and `expected_gate_outcome` (`"pass"`, `"warn"`, or `"block"`).
3. Run `python -m pytest evals -v` to validate schema, provenance, and metrics.

## Interpreting Metrics

- **Precision / False-Positive Rate (FPR)**: Share of flagged items whose predicted controls match ground truth (`TP / (TP + FP)`), and rate at which clean items are falsely flagged (`FP / (FP + TN)`).
- **Recall / False-Negative Rate (FNR)**: Share of flawed items detected with expected controls (`TP / (TP + FN)`), and missed flaws (`FN / (FN + TP)`).
- **Gate Accuracy**: Exact match rate on `pass` / `warn` / `block` gate decisions.
- **Time to Feedback**: Mean and p95 evaluation latency in milliseconds.
- **Cost per Run**: Token count, compute time, and estimated compute USD per item.
- **Judge Disagreement Rate**: Rate at which two independent `IndependentJudge` models disagree on predicted findings, highlighting borderline or ambiguous heuristics.
- **No Unmeasured Targets**: No target thresholds are asserted in code prior to measuring a baseline; CI fails only on regressions relative to `evals/baselines/baseline.json`.
