"""Semgrep SARIF scanner adapter using trusted catalog rules. @req REQ-004"""

from __future__ import annotations

import tempfile
from pathlib import Path

from app.scanners._adapter_utils import run_file_report
from app.scanners.base import Scanner


class SemgrepScanner(Scanner):
    """Run Semgrep using an explicitly supplied, trusted catalog rules file."""

    def __init__(
        self,
        config_path: Path,
        executable: str = "semgrep",
        temp_root: Path | None = None,
    ) -> None:
        if not config_path.is_file():
            raise FileNotFoundError(f"Semgrep rules file does not exist: {config_path}")
        self._config_path = config_path.resolve()
        self._executable = executable
        self._temp_root = temp_root

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        """Return SARIF from a deterministic scan of the checked-out tree."""
        del base, head
        temp_root = self._temp_root or repository / ".sdlc" / "tmp"
        temp_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="semgrep-", dir=temp_root) as directory:
            report_path = Path(directory) / "semgrep.sarif"
            command = [
                self._executable,
                "scan",
                "--config",
                str(self._config_path),
                "--sarif",
                "--output",
                str(report_path),
                "--metrics=off",
                str(repository),
            ]
            return run_file_report(
                command,
                cwd=repository,
                report_path=report_path,
                tool_name="Semgrep",
                accepted_exit_codes=frozenset({0, 1}),
            )
