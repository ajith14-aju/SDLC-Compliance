"""Pytest suite for Section 13.1 evaluations (corpora, targets, promptfoo, metrics, baseline)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "engine"))

from evals.promptfoo_provider import call_api  # noqa: E402
from evals.reporter import compare_against_baseline, render_markdown_report  # noqa: E402
from evals.runner import EvalRunReport, load_corpora, run_evaluation  # noqa: E402


def test_seeded_corpora_counts_and_ground_truth_provenance() -> None:
    """Verify 30 bad PRs, 20 flawed requirements, 10 flawed designs, dual review sample, and holdout."""
    prs, reqs, designs = load_corpora()

    bad_prs = [p for p in prs if p.category != "clean"]
    flawed_reqs = [r for r in reqs if r.category != "clean"]
    flawed_designs = [d for d in designs if d.category != "clean"]

    assert len(bad_prs) == 30
    assert len(flawed_reqs) == 20
    assert len(flawed_designs) == 10

    all_items = [*prs, *reqs, *designs]
    # Every item must be human-reviewed with at least one reviewer recorded.
    assert all(item.human_reviewed for item in all_items)
    assert all(len(item.reviewers) >= 1 for item in all_items)

    # A sample must have two human reviewers recorded.
    dual_reviewed = [item for item in all_items if len(item.reviewers) >= 2]
    assert len(dual_reviewed) >= 10

    # Mix of AI-drafted (flagged ai_generated=True) and hand-written / real-world cases.
    assert any(item.ai_generated for item in all_items)
    assert any(not item.ai_generated and item.source == "hand_written" for item in all_items)
    assert any(not item.ai_generated and item.source == "real_world_cve" for item in all_items)

    # Hold-out set must exist for all three corpora.
    for group in (prs, reqs, designs):
        assert any(item.split == "holdout" for item in group)
        assert any(item.split == "dev" for item in group)


def test_dast_targets_are_local_only() -> None:
    """Ensure DAST targets and compose config are strictly bound to localhost / 127.0.0.1."""
    evals_dir = _REPO_ROOT / "evals" / "targets"
    compose = yaml.safe_load((evals_dir / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    assert set(services.keys()) == {"juice-shop", "webgoat", "owasp-benchmark"}
    for svc in services.values():
        for mapping in svc["ports"]:
            assert str(mapping).startswith("127.0.0.1:"), f"Non-local port binding: {mapping}"

    allowlist = yaml.safe_load((evals_dir / "dast-allowlist.yaml").read_text("utf-8"))
    assert allowlist["policy"] == "local_targets_only"
    for target in allowlist["targets"]:
        assert "127.0.0.1" in target["url"]


def test_promptfoo_config_and_holdout_isolation() -> None:
    """Ensure promptfoo tests only dev-split items and refuses holdout items."""
    prs, reqs, designs = load_corpora()
    holdout_ids = {item.id for item in (*prs, *reqs, *designs) if item.split == "holdout"}

    pf = yaml.safe_load((_REPO_ROOT / "evals" / "promptfoo.yaml").read_text("utf-8"))
    assert len(pf["tests"]) >= 6
    for case in pf["tests"]:
        item_id = case["vars"]["item_id"]
        assert item_id not in holdout_ids, f"Holdout item {item_id} must not be used in promptfoo.yaml"
        res = call_api(item_id, {}, {"vars": {"item_id": item_id}})
        payload = json.loads(res["output"])
        assert payload["item_id"] == item_id

    sample_holdout = next(iter(sorted(holdout_ids)))
    blocked = call_api(sample_holdout, {}, {"vars": {"item_id": sample_holdout}})
    assert "error" in blocked


def test_eval_runner_metrics_and_baseline_regression_check() -> None:
    """Run full evaluation, render report, and compare against baseline if recorded."""
    report = run_evaluation()
    assert report.overall.total_items == 72
    assert 0.0 <= report.overall.precision <= 1.0
    assert 0.0 <= report.overall.false_positive_rate <= 1.0
    assert 0.0 <= report.overall.recall <= 1.0
    assert 0.0 <= report.overall.false_negative_rate <= 1.0
    assert 0.0 <= report.overall.gate_accuracy <= 1.0
    assert 0.0 <= report.overall.judge_disagreement_rate <= 1.0
    assert report.overall.mean_time_to_feedback_ms >= 0.0
    assert report.overall.total_tokens > 0

    md = render_markdown_report(report)
    assert "## Summary Metrics by Split" in md
    assert "## Breakdown by Artifact Kind" in md

    baseline_path = _REPO_ROOT / "evals" / "baselines" / "baseline.json"
    if baseline_path.is_file():
        baseline = EvalRunReport.model_validate(json.loads(baseline_path.read_text("utf-8")))
        regressions = compare_against_baseline(report, baseline)
        assert regressions == [], f"Regressions vs baseline: {regressions}"
