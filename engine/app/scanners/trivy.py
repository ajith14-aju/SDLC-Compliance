"""Trivy SARIF adapter for repository and optional container-image scans. @req REQ-004"""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

from app.scanners._adapter_utils import run_file_report
from app.scanners.base import Scanner


class TrivyScanner(Scanner):
    """Scan filesystem dependencies/configuration and an optional immutable image ref."""

    def __init__(
        self,
        executable: str = "trivy",
        temp_root: Path | None = None,
        image: str | None = None,
    ) -> None:
        self._executable = executable
        self._temp_root = temp_root
        if image is not None and not re.fullmatch(r".+@sha256:[0-9a-f]{64}", image):
            raise ValueError("Trivy container image references must be pinned by SHA-256 digest")
        self._image = image

    def scan(
        self,
        repository: Path,
        base: str,
        head: str,
    ) -> dict[str, object]:
        """Return SARIF runs for filesystem and optional container image scans."""
        del base, head
        temp_root = self._temp_root or repository / ".sdlc" / "tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        reports: list[dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="trivy-", dir=temp_root) as directory:
            report_path = Path(directory) / "filesystem.sarif"
            command = [
                self._executable,
                "fs",
                "--scanners",
                "vuln,misconfig,license",
                "--format",
                "sarif",
                "--output",
                str(report_path),
                "--exit-code",
                "0",
                str(repository),
            ]
            reports.append(
                run_file_report(
                    command,
                    cwd=repository,
                    report_path=report_path,
                    tool_name="Trivy",
                )
            )
            if self._image is not None:
                if not self._image.strip():
                    raise ValueError("container image reference must not be empty")
                image_report_path = Path(directory) / "image.sarif"
                image_command = [
                    self._executable,
                    "image",
                    "--scanners",
                    "vuln,misconfig,license",
                    "--format",
                    "sarif",
                    "--output",
                    str(image_report_path),
                    "--exit-code",
                    "0",
                    self._image,
                ]
                reports.append(
                    run_file_report(
                        image_command,
                        cwd=repository,
                        report_path=image_report_path,
                        tool_name="Trivy image",
                    )
                )
        return {
            "version": "2.1.0",
            "runs": [
                run for report in reports for run in report.get("runs", []) if isinstance(run, dict)
            ],
        }
