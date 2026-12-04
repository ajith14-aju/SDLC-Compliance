"""OSV-Scanner native SARIF adapter. @req REQ-004"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.scanners._adapter_utils import ScannerAdapterError
from app.scanners.base import Scanner
from app.scanners.sarif_models import SarifError, parse_sarif


class OsvScanner(Scanner):
    """Run OSV-Scanner in SARIF mode while keeping report output local."""

    def __init__(self, executable: str = "osv-scanner") -> None:
        self._executable = executable

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        """Return validated SARIF for the repository's lockfiles and SBOMs."""
        del base, head
        try:
            completed = subprocess.run(
                [self._executable, "scan", "--format", "sarif", str(repository)],
                cwd=repository,
                check=False,
                capture_output=True,
                text=True,
                timeout=900,
            )
        except FileNotFoundError as error:
            raise ScannerAdapterError("OSV-Scanner executable was not found") from error
        except subprocess.TimeoutExpired as error:
            raise ScannerAdapterError("OSV-Scanner scan timed out") from error
        if completed.returncode not in (0, 1):
            raise ScannerAdapterError(f"OSV-Scanner failed with exit code {completed.returncode}")
        try:
            report: Any = json.loads(completed.stdout)
            parse_sarif(report)
        except (json.JSONDecodeError, SarifError) as error:
            raise ScannerAdapterError("OSV-Scanner did not return valid SARIF") from error
        if not isinstance(report, dict):
            raise ScannerAdapterError("OSV-Scanner SARIF root must be an object")
        return report
