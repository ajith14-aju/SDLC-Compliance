"""CLI for running Section 13.1 evaluations, generating baselines, and checking regressions."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from evals.reporter import compare_against_baseline, write_report_artifacts
from evals.runner import EvalRunReport, run_evaluation

_EVALS_DIR = Path(__file__).resolve().parent
_DEFAULT_BASELINE_JSON = _EVALS_DIR / "baselines" / "baseline.json"
_DEFAULT_BASELINE_MD = _EVALS_DIR / "baselines" / "baseline.md"
_DEFAULT_LATEST_JSON = _EVALS_DIR / "reports" / "latest.json"
_DEFAULT_LATEST_MD = _EVALS_DIR / "reports" / "latest.md"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SDLC Governance Eval Runner")
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run evaluation and write latest report")
    run_cmd.add_argument("--json-out", type=Path, default=_DEFAULT_LATEST_JSON)
    run_cmd.add_argument("--md-out", type=Path, default=_DEFAULT_LATEST_MD)

    base_cmd = sub.add_parser("baseline", help="Measure and record baseline JSON + Markdown")
    base_cmd.add_argument("--json-out", type=Path, default=_DEFAULT_BASELINE_JSON)
    base_cmd.add_argument("--md-out", type=Path, default=_DEFAULT_BASELINE_MD)

    cmp_cmd = sub.add_parser("compare", help="Compare current eval against recorded baseline")
    cmp_cmd.add_argument("--baseline", type=Path, default=_DEFAULT_BASELINE_JSON)
    cmp_cmd.add_argument("--fail-on-regression", action="store_true")

    args = parser.parse_args(argv)
    report = run_evaluation()

    if args.command == "run":
        write_report_artifacts(report, args.json_out, args.md_out)
        print(f"Wrote eval report to {args.json_out} and {args.md_out}")
        return 0

    if args.command == "baseline":
        write_report_artifacts(
            report,
            args.json_out,
            args.md_out,
            title="SDLC Governance Measured Baseline",
        )
        print(f"Recorded baseline to {args.json_out} and {args.md_out}")
        return 0

    if args.command == "compare":
        if not args.baseline.is_file():
            print(f"No baseline recorded at {args.baseline}; skipping regression check.")
            return 0
        baseline_report = EvalRunReport.model_validate(json.loads(args.baseline.read_text("utf-8")))
        issues = compare_against_baseline(report, baseline_report)
        write_report_artifacts(report, _DEFAULT_LATEST_JSON, _DEFAULT_LATEST_MD)
        if issues:
            for issue in issues:
                print(f"REGRESSION [{issue.split}] {issue.reason}", file=sys.stderr)
            return 1 if args.fail_on_regression else 0
        print("No regressions detected against baseline.")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
