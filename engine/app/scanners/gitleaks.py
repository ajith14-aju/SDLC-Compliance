"""gitleaks SARIF scanner adapter. @req REQ-004"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from app.scanners.base import Scanner


class ScannerError(RuntimeError):
    """Raised when gitleaks cannot produce a valid SARIF report."""


class GitleaksScanner(Scanner):
    """Invoke gitleaks with a safe argument vector and parse its SARIF report."""

    def __init__(self, executable: str | None = None, temp_root: Path | None = None) -> None:
        self._executable = executable or os.environ.get("GITLEAKS_BIN", "gitleaks")
        self._trusted_resources = Path(__file__).resolve().parents[1] / "resources"
        self._temp_root = temp_root

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        """Scan commits in base..head and return SARIF; @req REQ-004."""
        if base == head:
            return self._scan(repository, ["dir"], repository)
        return self._scan(repository, ["git", "--log-opts", f"{base}..{head}"])

    def scan_file(self, repository: Path, file_path: Path) -> dict[str, object]:
        """Scan one saved workspace file without requiring a commit; @req REQ-017."""
        return self._scan(repository, ["dir"], file_path)

    def _scan(
        self, repository: Path, scan_arguments: list[str], file_path: Path | None = None
    ) -> dict[str, object]:
        temp_root = self._temp_root or repository / ".sdlc" / "tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="gitleaks-", dir=temp_root) as temp_dir:
            report_path = Path(temp_dir) / "report.sarif"
            command = [
                self._executable,
                *scan_arguments,
                "--report-format",
                "sarif",
                "--report-path",
                str(report_path),
                "--config",
                str(self._trusted_resources / "gitleaks-default.toml"),
                "--gitleaks-ignore-path",
                str(self._trusted_resources),
                "--ignore-gitleaks-allow",
                "--exit-code",
                "0",
            ]
            if file_path is not None:
                command.append(str(file_path))
            try:
                result = subprocess.run(
                    command,
                    cwd=repository,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
            except FileNotFoundError as error:
                raise ScannerError(
                    "gitleaks was not found; install the pinned scanner version"
                ) from error
            except subprocess.TimeoutExpired as error:
                raise ScannerError("gitleaks timed out") from error

            if result.returncode != 0:
                raise ScannerError("gitleaks failed to produce a report")
            try:
                report = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise ScannerError("gitleaks returned invalid SARIF") from error
            if not isinstance(report, dict):
                raise ScannerError("gitleaks SARIF root must be an object")
            return report
