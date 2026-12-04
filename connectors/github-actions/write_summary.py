"""Write a sanitized GitHub Actions step summary. @req REQ-017"""

from __future__ import annotations

import json
import os
import sys
from html import escape
from pathlib import Path
from typing import Any


def main() -> int:
    """Append only control IDs and file:line locations to GitHub's summary."""
    report_path = Path(sys.argv[1])
    report: dict[str, Any] = json.loads(report_path.read_text(encoding="utf-8"))
    lines = [
        f"## {report['authority_label']}",
        f"Decision: **{report['decision'].upper()}**",
        "",
    ]
    for finding in report["findings"]:
        control_id = escape(str(finding["control_id"]))
        file_name = finding.get("file")
        line = finding.get("line")
        if isinstance(file_name, str) and isinstance(line, int):
            location = f"{escape(file_name)}:{line}"
        else:
            location = f"evidence {escape(str(finding.get('evidence_ref', 'unavailable')))}"
        lines.append(f"- <code>{control_id}</code> - <code>{location}</code>")
    if not report["findings"]:
        if report.get("errors"):
            lines.append(f"Ingestion errors: {len(report['errors'])}")
        else:
            lines.append("No findings.")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        raise RuntimeError("GITHUB_STEP_SUMMARY is not configured")
    with Path(summary_path).open("a", encoding="utf-8") as summary:
        summary.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
