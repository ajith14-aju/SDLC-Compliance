"""SonarQube Web API adapter for SARIF 2.1.0. @req REQ-004"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

_METRIC_KEYS = (
    "bugs",
    "vulnerabilities",
    "code_smells",
    "coverage",
    "duplicated_lines_density",
    "ncloc",
)
_SEVERITY_LEVELS = {
    "BLOCKER": "error",
    "CRITICAL": "error",
    "MAJOR": "warning",
    "MINOR": "note",
    "INFO": "note",
}
_SEVERITY_SCORES = {
    "BLOCKER": "10.0",
    "CRITICAL": "9.0",
    "MAJOR": "7.0",
    "MINOR": "4.0",
    "INFO": "1.0",
}
_PROJECT_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
_SUPPORTED_SERVER_PREFIX = "2026.5"


class SonarQubeAdapterError(RuntimeError):
    """Raised when SonarQube API data cannot be retrieved or adapted."""


def branch_project_key(base_key: str, branch: str, pull_request: str | None = None) -> str:
    """Create a stable Community Edition project key isolated to one branch or PR."""
    if not _PROJECT_KEY_PATTERN.fullmatch(base_key) or len(base_key) > 300:
        raise SonarQubeAdapterError("SonarQube base project key contains unsupported characters")
    if not branch or branch != branch.strip():
        raise SonarQubeAdapterError(
            "branch name must be non-empty and have no surrounding whitespace"
        )
    branch_slug = re.sub(r"[^a-z0-9]+", "_", branch.casefold()).strip("_")[:48] or "branch"
    branch_hash = hashlib.sha256(f"{pull_request or ''}\0{branch}".encode()).hexdigest()[:12]
    if pull_request is not None:
        if not pull_request.isdecimal() or int(pull_request) < 1:
            raise SonarQubeAdapterError("pull request number must be a positive integer")
        suffix = f"sdlc_pr_{pull_request}_{branch_slug}_{branch_hash}"
    elif branch == "main":
        suffix = "sdlc_main"
    else:
        suffix = f"sdlc_branch_{branch_slug}_{branch_hash}"
    return f"{base_key}_{suffix}"


def sonarqube_snapshot_to_sarif(
    project_key: str,
    issues_payload: dict[str, Any],
    measures_payload: dict[str, Any],
    server_version: str,
) -> dict[str, Any]:
    """Convert issue and measures API responses to a SARIF 2.1.0 document."""
    _require_supported_server_version(server_version)
    issues = issues_payload.get("issues")
    if not isinstance(issues, list):
        raise SonarQubeAdapterError("SonarQube issues response must contain an issues array")

    component = measures_payload.get("component")
    if not isinstance(component, dict):
        raise SonarQubeAdapterError("SonarQube measures response must contain a component")
    measures = component.get("measures", [])
    if not isinstance(measures, list):
        raise SonarQubeAdapterError("SonarQube measures response must contain a measures array")

    metrics: dict[str, str] = {}
    for measure in measures:
        if isinstance(measure, dict):
            metric = measure.get("metric")
            value = measure.get("value")
            if isinstance(metric, str) and isinstance(value, str):
                metrics[metric] = value

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for issue in issues:
        if not isinstance(issue, dict):
            raise SonarQubeAdapterError("SonarQube issues response contains a non-object issue")
        rule_id = issue.get("rule")
        issue_key = issue.get("key")
        severity = issue.get("severity")
        if not isinstance(rule_id, str) or not rule_id:
            raise SonarQubeAdapterError("SonarQube issue is missing its rule key")
        if not isinstance(issue_key, str) or not issue_key:
            raise SonarQubeAdapterError("SonarQube issue is missing its issue key")
        if not isinstance(severity, str) or severity not in _SEVERITY_LEVELS:
            raise SonarQubeAdapterError("SonarQube issue has an unsupported severity")

        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": "SonarQube issue"},
                "properties": {"security-severity": _SEVERITY_SCORES[severity]},
            },
        )
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _SEVERITY_LEVELS[severity],
            "message": {"text": "SonarQube issue; details are retained in local evidence."},
            "properties": {
                "sonar.issueKey": issue_key,
                "sonar.rawIssue": issue,
                "security-severity": _SEVERITY_SCORES[severity],
            },
            "locations": [],
        }
        location = _issue_location(project_key, issue)
        if location is not None:
            result["locations"] = [location]
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SonarQube",
                        "version": server_version,
                        "informationUri": "https://docs.sonarsource.com/sonarqube-server/",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "sonar.projectKey": project_key,
                    "sonar.metrics": metrics,
                    "sonar.metricsSource": "api/measures/component",
                },
            }
        ],
    }


def _issue_location(project_key: str, issue: dict[str, Any]) -> dict[str, Any] | None:
    component = issue.get("component")
    line = issue.get("line")
    if not isinstance(component, str) or not isinstance(line, int) or isinstance(line, bool):
        return None
    if line < 1:
        return None
    prefix = f"{project_key}:"
    if not component.startswith(prefix):
        return None
    component_path = issue.get("componentPath")
    path = (
        component_path
        if isinstance(component_path, str)
        else component[len(prefix) :].rsplit(":", maxsplit=1)[-1]
    ).replace("\\", "/")
    parsed = PurePosixPath(path)
    if not path or parsed.is_absolute() or any(part in {"", ".", ".."} for part in parsed.parts):
        return None
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", path):
        return None
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": parsed.as_posix()},
            "region": {"startLine": line},
        }
    }


def _api_get(
    base_url: str, token: str, endpoint: str, parameters: dict[str, str]
) -> dict[str, Any]:
    query = urlencode(parameters)
    request = Request(
        f"{base_url.rstrip('/')}/api/{endpoint}?{query}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            payload = json.loads(response.read())
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as error:
        raise SonarQubeAdapterError(f"SonarQube API request failed for {endpoint}") from error
    if not isinstance(payload, dict):
        raise SonarQubeAdapterError(f"SonarQube API response for {endpoint} must be an object")
    return payload


def _api_get_text(base_url: str, token: str, endpoint: str) -> str:
    request = Request(
        f"{base_url.rstrip('/')}/api/{endpoint}",
        headers={"Authorization": f"Bearer {token}", "Accept": "text/plain"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            value: str = response.read().decode("utf-8").strip()
    except (HTTPError, URLError, TimeoutError, UnicodeDecodeError) as error:
        raise SonarQubeAdapterError(f"SonarQube API request failed for {endpoint}") from error
    if not value:
        raise SonarQubeAdapterError(f"SonarQube API response for {endpoint} must not be empty")
    return value


def _require_supported_server_version(version: str) -> None:
    if version != _SUPPORTED_SERVER_PREFIX and not version.startswith(
        f"{_SUPPORTED_SERVER_PREFIX}."
    ):
        raise SonarQubeAdapterError(
            "SonarQube adapter supports only the verified 2026.5 server API series"
        )


def _api_post(base_url: str, token: str, endpoint: str, parameters: dict[str, str]) -> None:
    request = Request(
        f"{base_url.rstrip('/')}/api/{endpoint}",
        data=urlencode(parameters).encode("ascii"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=30):
            return
    except (HTTPError, URLError, TimeoutError) as error:
        raise SonarQubeAdapterError(f"SonarQube API request failed for {endpoint}") from error


def stale_branch_project_keys(
    projects: list[dict[str, Any]],
    base_key: str,
    cutoff: datetime,
) -> tuple[str, ...]:
    """Select only generated non-main projects whose last scan predates the cutoff."""
    prefix = f"{base_key}_sdlc_"
    main_key = f"{base_key}_sdlc_main"
    stale: list[str] = []
    for project in projects:
        key = project.get("key")
        analyzed_at = project.get("lastAnalysisDate")
        if not isinstance(key, str) or not key.startswith(prefix) or key == main_key:
            continue
        if not isinstance(analyzed_at, str) or not analyzed_at:
            continue
        try:
            timestamp = datetime.fromisoformat(analyzed_at.replace("Z", "+00:00"))
        except ValueError as error:
            raise SonarQubeAdapterError(
                f"SonarQube returned an invalid lastAnalysisDate for {key}"
            ) from error
        if timestamp.tzinfo is None:
            raise SonarQubeAdapterError(
                f"SonarQube returned a timezone-naive lastAnalysisDate for {key}"
            )
        if timestamp.astimezone(UTC) < cutoff.astimezone(UTC):
            stale.append(key)
    return tuple(sorted(stale))


def cleanup_stale_branch_projects(
    base_url: str,
    token: str,
    base_key: str,
    retention_days: int = 30,
    now: datetime | None = None,
) -> tuple[str, ...]:
    """Delete only old generated branch/PR projects, never the main project."""
    if retention_days < 30:
        raise SonarQubeAdapterError("branch project retention must be at least 30 days")
    current_time = now or datetime.now(UTC)
    if current_time.tzinfo is None:
        raise SonarQubeAdapterError("cleanup clock must include a timezone")
    _require_supported_server_version(_api_get_text(base_url, token, "server/version"))
    cutoff = current_time - timedelta(days=retention_days)
    page = 1
    projects: list[dict[str, Any]] = []
    while True:
        payload = _api_get(
            base_url,
            token,
            "projects/search",
            {
                "q": f"{base_key}_sdlc_",
                "qualifiers": "TRK",
                "ps": "500",
                "p": str(page),
            },
        )
        components = payload.get("components")
        paging = payload.get("paging")
        if not isinstance(components, list) or not isinstance(paging, dict):
            raise SonarQubeAdapterError("SonarQube project search response has an invalid shape")
        projects.extend(item for item in components if isinstance(item, dict))
        total = paging.get("total")
        if not isinstance(total, int) or total < 0:
            raise SonarQubeAdapterError("SonarQube project search response has an invalid total")
        if len(projects) >= total:
            break
        page += 1

    stale = stale_branch_project_keys(projects, base_key, cutoff)
    for project_key in stale:
        _api_post(base_url, token, "projects/delete", {"project": project_key})
    return stale


def fetch_project_snapshot(base_url: str, token: str, project_key: str) -> dict[str, Any]:
    """Fetch all open issues and the selected project measures from the Web API."""
    server_version = _api_get_text(base_url, token, "server/version")
    _require_supported_server_version(server_version)
    page = 1
    all_issues: list[dict[str, Any]] = []
    while True:
        payload = _api_get(
            base_url,
            token,
            "issues/search",
            {
                "componentKeys": project_key,
                "statuses": "OPEN,CONFIRMED,REOPENED",
                "ps": "500",
                "p": str(page),
            },
        )
        issues = payload.get("issues")
        paging = payload.get("paging")
        if not isinstance(issues, list) or not isinstance(paging, dict):
            raise SonarQubeAdapterError("SonarQube issues response has an invalid paging shape")
        all_issues.extend(issues)
        total = paging.get("total")
        if not isinstance(total, int) or total < 0:
            raise SonarQubeAdapterError("SonarQube issues response has an invalid total count")
        if len(all_issues) >= total:
            break
        page += 1

    measures = _api_get(
        base_url,
        token,
        "measures/component",
        {
            "component": project_key,
            "metricKeys": ",".join(_METRIC_KEYS),
        },
    )
    return {
        "issues": {"issues": all_issues},
        "measures": measures,
        "serverVersion": server_version,
    }


def main() -> int:
    """Fetch SonarQube API evidence and write its adapted SARIF report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-key", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    base_url = os.environ.get("SONAR_HOST_URL")
    token = os.environ.get("SONAR_TOKEN")
    if not base_url or not token:
        parser.error("SONAR_HOST_URL and SONAR_TOKEN must be configured")
    try:
        snapshot = fetch_project_snapshot(base_url, token, args.project_key)
        report = sonarqube_snapshot_to_sarif(
            args.project_key,
            snapshot["issues"],
            snapshot["measures"],
            snapshot["serverVersion"],
        )
        with open(args.output, "w", encoding="utf-8") as output_file:
            json.dump(report, output_file, ensure_ascii=True, indent=2)
            output_file.write("\n")
    except (OSError, SonarQubeAdapterError) as error:
        print(str(error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
