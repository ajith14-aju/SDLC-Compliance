"""CLI for removing stale SonarQube Community Edition branch projects."""

from __future__ import annotations

import argparse
import os
import sys

from app.scanners.sonarqube import (
    SonarQubeAdapterError,
    cleanup_stale_branch_projects,
)


def main() -> int:
    """Delete aged generated branch projects and preserve the main project."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-project-key", required=True)
    parser.add_argument("--retention-days", type=int, default=30)
    args = parser.parse_args()
    base_url = os.environ.get("SONAR_HOST_URL")
    token = os.environ.get("SONAR_CLEANUP_TOKEN")
    if not base_url or not token:
        parser.error("SONAR_HOST_URL and SONAR_CLEANUP_TOKEN must be configured")
    try:
        removed = cleanup_stale_branch_projects(
            base_url,
            token,
            args.base_project_key,
            args.retention_days,
        )
    except SonarQubeAdapterError as error:
        print(str(error), file=sys.stderr)
        return 2
    print(f"Removed {len(removed)} stale SonarQube branch project(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
