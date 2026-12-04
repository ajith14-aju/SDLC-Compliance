"""Baseline report generator (Markdown + JSON) and regression comparator."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from evals.runner import EvalRunReport, SplitMetrics


@dataclass(frozen=True)
class RegressionIssue:
    metric: str
    split: str
    baseline: float
    current: float
    reason: str


def render_markdown_report(report: EvalRunReport, title: str = "SDLC Governance Evaluation Report") -> str:
    """Render an EvalRunReport as a Markdown summary table."""
    lines = [
        f"# {title}",
        "",
        f"- **Schema version**: `{report.schema_version}`",
        f"- **Total evaluated items**: {report.overall.total_items} "
        f"(dev: {report.dev.total_items}, holdout: {report.holdout.total_items})",
        "",
        "## Summary Metrics by Split",
        "",
        "| Split | Items | Precision | FPR | Recall | FNR | Gate Accuracy | Mean Latency (ms) | p95 Latency (ms) | Avg Tokens | Est. Cost (USD) | Judge Disagreement |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, m in (("overall", report.overall), ("dev", report.dev), ("holdout", report.holdout)):
        lines.append(_metric_row(name, m))

    lines.extend(
        [
            "",
            "## Breakdown by Artifact Kind",
            "",
            "| Kind | Items | Precision | FPR | Recall | FNR | Gate Accuracy | Mean Latency (ms) | p95 Latency (ms) | Avg Tokens | Est. Cost (USD) | Judge Disagreement |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for kind, m in report.by_kind.items():
        lines.append(_metric_row(kind, m))

    lines.append("")
    return "\n".join(lines)


def _metric_row(label: str, m: SplitMetrics) -> str:
    return (
        f"| {label} | {m.total_items} | {m.precision:.4f} | {m.false_positive_rate:.4f} | "
        f"{m.recall:.4f} | {m.false_negative_rate:.4f} | {m.gate_accuracy:.4f} | "
        f"{m.mean_time_to_feedback_ms:.2f} | {m.p95_time_to_feedback_ms:.2f} | "
        f"{m.avg_tokens_per_run:.1f} | ${m.estimated_cost_usd:.6f} | {m.judge_disagreement_rate:.4f} |"
    )


def write_report_artifacts(
    report: EvalRunReport,
    json_path: Path,
    markdown_path: Path,
    title: str = "SDLC Governance Evaluation Report",
) -> None:
    """Write JSON and Markdown report files."""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report.model_dump(mode="json"), indent=2) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(render_markdown_report(report, title=title), encoding="utf-8")


def compare_against_baseline(
    current: EvalRunReport,
    baseline: EvalRunReport,
    *,
    metric_tolerance: float = 0.005,
    judge_tolerance: float = 0.02,
) -> list[RegressionIssue]:
    """Compare current run against a recorded baseline; return any regressions."""
    issues: list[RegressionIssue] = []
    for split_name in ("overall", "dev", "holdout"):
        cur: SplitMetrics = getattr(current, split_name)
        base: SplitMetrics = getattr(baseline, split_name)

        for higher_is_better in ("precision", "recall", "gate_accuracy"):
            c_val = float(getattr(cur, higher_is_better))
            b_val = float(getattr(base, higher_is_better))
            if c_val + metric_tolerance < b_val:
                issues.append(
                    RegressionIssue(
                        metric=higher_is_better,
                        split=split_name,
                        baseline=b_val,
                        current=c_val,
                        reason=f"{higher_is_better} dropped from {b_val:.4f} to {c_val:.4f}",
                    )
                )

        for lower_is_better in ("false_positive_rate", "false_negative_rate"):
            c_val = float(getattr(cur, lower_is_better))
            b_val = float(getattr(base, lower_is_better))
            if c_val - metric_tolerance > b_val:
                issues.append(
                    RegressionIssue(
                        metric=lower_is_better,
                        split=split_name,
                        baseline=b_val,
                        current=c_val,
                        reason=f"{lower_is_better} increased from {b_val:.4f} to {c_val:.4f}",
                    )
                )

        if cur.judge_disagreement_rate - judge_tolerance > base.judge_disagreement_rate:
            issues.append(
                RegressionIssue(
                    metric="judge_disagreement_rate",
                    split=split_name,
                    baseline=base.judge_disagreement_rate,
                    current=cur.judge_disagreement_rate,
                    reason=(
                        f"judge_disagreement_rate increased from "
                        f"{base.judge_disagreement_rate:.4f} to {cur.judge_disagreement_rate:.4f}"
                    ),
                )
            )

    return issues
