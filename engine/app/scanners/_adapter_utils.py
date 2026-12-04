"""Shared subprocess and SARIF helpers for scanner adapters. @req REQ-004"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from app.scanners.sarif_models import SarifError, parse_sarif


class ScannerAdapterError(RuntimeError):
    """Raised when an external scanner cannot produce valid SARIF."""


def load_sarif(path: Path, tool_name: str) -> dict[str, Any]:
    """Read and validate a scanner-generated SARIF document."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ScannerAdapterError(f"{tool_name} did not write valid SARIF") from error
    try:
        parse_sarif(value)
    except SarifError as error:
        raise ScannerAdapterError(f"{tool_name} wrote invalid SARIF 2.1.0") from error
    if not isinstance(value, dict):
        raise ScannerAdapterError(f"{tool_name} SARIF root must be an object")
    return value


def run_file_report(
    command: list[str],
    *,
    cwd: Path,
    report_path: Path,
    tool_name: str,
    accepted_exit_codes: frozenset[int] = frozenset({0}),
) -> dict[str, Any]:
    """Run a scanner with a bounded timeout and read its SARIF report."""
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=900,
        )
    except FileNotFoundError as error:
        raise ScannerAdapterError(f"{tool_name} executable was not found") from error
    except subprocess.TimeoutExpired as error:
        raise ScannerAdapterError(f"{tool_name} scan timed out") from error
    if completed.returncode not in accepted_exit_codes:
        raise ScannerAdapterError(f"{tool_name} failed with exit code {completed.returncode}")
    return load_sarif(report_path, tool_name)
