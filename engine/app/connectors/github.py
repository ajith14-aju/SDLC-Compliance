"""Authenticated, read-only GitHub REST API access for CI governance. @req REQ-006"""

# @req REQ-006

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

from pydantic import BaseModel, ConfigDict, Field

from app.connectors.base import (
    CIConnector,
    ConnectorEvidence,
    ConnectorPayload,
    ConnectorSet,
    IssueRequest,
    IssueTrackerConnector,
    ProviderName,
    ScannerConnector,
    SourceControlConnector,
)

_PAGE_SIZE = 100


class GitHubEvidence(BaseModel):
    """Content address for one exact GitHub API response."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    endpoint: str = Field(min_length=1)
    content_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class GitHubPayload(BaseModel):
    """JSON response plus the references needed to reproduce its evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    data: dict[str, object] | list[object]
    evidence: tuple[GitHubEvidence, ...] = Field(min_length=1)


class TransportResponse(BaseModel):
    """Minimal HTTP response fields consumed by the connector."""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid", frozen=True)

    status_code: int = Field(ge=100, le=599)
    body: bytes
    headers: Mapping[str, str] = Field(default_factory=dict)


class GitHubTransport(Protocol):
    """Synchronous GET transport; tests inject a deterministic implementation."""

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> TransportResponse:
        """Return the raw status, headers, and body for a GET request."""


class UrllibGitHubTransport:
    """Standard-library HTTPS transport; it never logs credentials or response bodies."""

    def get(
        self,
        url: str,
        *,
        headers: Mapping[str, str],
        timeout_seconds: float,
    ) -> TransportResponse:
        """Issue one GET request and preserve HTTP errors as responses."""
        request = Request(url, headers=dict(headers), method="GET")
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                return TransportResponse(
                    status_code=response.status,
                    body=response.read(),
                    headers=dict(response.headers.items()),
                )
        except HTTPError as error:
            return TransportResponse(
                status_code=error.code,
                body=error.read(),
                headers=dict(error.headers.items()) if error.headers else {},
            )


class GitHubAPIError(RuntimeError):
    """A failed or malformed GitHub request with hash-only evidence."""

    def __init__(
        self,
        *,
        endpoint: str,
        status_code: int | None,
        evidence: GitHubEvidence,
        reason: str,
    ) -> None:
        self.endpoint = endpoint
        self.status_code = status_code
        self.evidence = evidence
        super().__init__(reason)


class GitHubRestClient:
    """Read-only GitHub REST client with response hashing and bounded pagination."""

    def __init__(
        self,
        token: str,
        *,
        transport: GitHubTransport | None = None,
        api_base_url: str = "https://api.github.com",
        timeout_seconds: float = 10.0,
        max_pages: int = 100,
    ) -> None:
        if not token or any(character.isspace() for character in token):
            raise ValueError("a non-empty GitHub token without whitespace is required")
        parsed_base = urlparse(api_base_url)
        if (
            parsed_base.scheme != "https"
            or not parsed_base.netloc
            or parsed_base.username is not None
            or parsed_base.password is not None
            or parsed_base.query
            or parsed_base.fragment
        ):
            raise ValueError("GitHub API base URL must be an HTTPS origin or prefix")
        if timeout_seconds <= 0 or max_pages < 1:
            raise ValueError("timeout_seconds and max_pages must be positive")
        self._token = token
        self._transport = transport or UrllibGitHubTransport()
        self._api_base_url = api_base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._max_pages = max_pages

    def get_authenticated_user(self) -> GitHubPayload:
        """Resolve an OAuth token to its immutable GitHub account subject."""
        return self._get("/user")

    def get_commit(self, owner: str, repository: str, revision: str) -> GitHubPayload:
        """Fetch verified commit associations without treating author email as identity."""
        return self._get(
            f"/repos/{_segment(owner)}/{_segment(repository)}/commits/{quote(revision, safe='')}"
        )

    def get_branch_protection(self, owner: str, repository: str, branch: str) -> GitHubPayload:
        """Fetch protection settings for one exact branch."""
        return self._get(
            f"/repos/{_segment(owner)}/{_segment(repository)}/branches/"
            f"{quote(branch, safe='')}/protection",
        )

    def get_check_runs(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        """Fetch all check runs for a commit ref."""
        endpoint = (
            f"/repos/{_segment(owner)}/{_segment(repository)}/commits/"
            f"{quote(ref, safe='')}/check-runs"
        )
        return self._get_paginated_object(endpoint, "check_runs")

    def get_commit_statuses(self, owner: str, repository: str, ref: str) -> GitHubPayload:
        """Fetch all legacy commit statuses for a commit ref."""
        endpoint = (
            f"/repos/{_segment(owner)}/{_segment(repository)}/commits/"
            f"{quote(ref, safe='')}/statuses"
        )
        return self._get_paginated_list(endpoint)

    def get_rulesets(self, owner: str, repository: str) -> GitHubPayload:
        """Fetch repository rulesets and their full bypass configuration."""
        base_endpoint = (
            f"/repos/{_segment(owner)}/{_segment(repository)}/rulesets?includes_parents=true"
        )
        listing = self._get_paginated_list(base_endpoint)
        expanded: list[object] = []
        evidence = list(listing.evidence)
        for item in listing.data:
            if not isinstance(item, dict) or isinstance(item.get("id"), bool):
                raise _payload_error(base_endpoint, listing.evidence[-1], "invalid ruleset listing")
            ruleset_id = item.get("id")
            if not isinstance(ruleset_id, int):
                raise _payload_error(base_endpoint, listing.evidence[-1], "invalid ruleset ID")
            detail = self._get(f"{base_endpoint}/{ruleset_id}")
            expanded.append(detail.data)
            evidence.extend(detail.evidence)
        return GitHubPayload(data=expanded, evidence=tuple(evidence))

    def get_pull_request(
        self,
        owner: str,
        repository: str,
        pull_number: int,
    ) -> GitHubPayload:
        """Fetch one pull request's author, head, and merge state."""
        _validate_pull_number(pull_number)
        return self._get(
            f"/repos/{_segment(owner)}/{_segment(repository)}/pulls/{pull_number}",
        )

    def get_reviews(
        self,
        owner: str,
        repository: str,
        pull_number: int,
    ) -> GitHubPayload:
        """Fetch every review on one pull request."""
        _validate_pull_number(pull_number)
        endpoint = f"/repos/{_segment(owner)}/{_segment(repository)}/pulls/{pull_number}/reviews"
        return self._get_paginated_list(endpoint)

    def get_deployments(self, owner: str, repository: str) -> GitHubPayload:
        """Fetch all repository deployments with response hashes."""
        endpoint = f"/repos/{_segment(owner)}/{_segment(repository)}/deployments"
        return self._get_paginated_list(endpoint)

    def get_collaborators(self, owner: str, repository: str) -> GitHubPayload:
        """Fetch collaborators and effective repository roles."""
        endpoint = f"/repos/{_segment(owner)}/{_segment(repository)}/collaborators?affiliation=all"
        return self._get_paginated_list(endpoint)

    def get_audit_log(self, owner: str, repository: str) -> GitHubPayload:
        """Fetch repository audit events for branch-policy override analysis."""
        endpoint = f"/orgs/{_segment(owner)}/audit-log"
        query = urlencode(
            {
                "include": "all",
                "per_page": str(_PAGE_SIZE),
                "phrase": f"repo:{owner}/{repository}",
            }
        )
        return self._get_paginated_list(f"{endpoint}?{query}")

    def _get_paginated_list(self, endpoint: str) -> GitHubPayload:
        """Read a list endpoint until its final page, failing on a pagination cap."""
        items: list[object] = []
        evidence: list[GitHubEvidence] = []
        for page in range(1, self._max_pages + 1):
            page_endpoint = _with_page(endpoint, page)
            response = self._get(page_endpoint)
            evidence.extend(response.evidence)
            if not isinstance(response.data, list):
                raise _payload_error(page_endpoint, response.evidence[0], "expected a JSON list")
            items.extend(response.data)
            if len(response.data) < _PAGE_SIZE:
                return GitHubPayload(data=items, evidence=tuple(evidence))
        raise _payload_error(endpoint, evidence[-1], "pagination limit reached")

    def _get_paginated_object(self, endpoint: str, list_key: str) -> GitHubPayload:
        """Read an object-wrapped list endpoint such as check-runs."""
        items: list[object] = []
        evidence: list[GitHubEvidence] = []
        for page in range(1, self._max_pages + 1):
            page_endpoint = _with_page(endpoint, page)
            response = self._get(page_endpoint)
            evidence.extend(response.evidence)
            if not isinstance(response.data, dict) or not isinstance(
                response.data.get(list_key), list
            ):
                raise _payload_error(page_endpoint, response.evidence[0], "invalid list response")
            page_items = response.data[list_key]
            assert isinstance(page_items, list)
            items.extend(page_items)
            if len(page_items) < _PAGE_SIZE:
                return GitHubPayload(
                    data={"total_count": len(items), list_key: items},
                    evidence=tuple(evidence),
                )
        raise _payload_error(endpoint, evidence[-1], "pagination limit reached")

    def _get(self, endpoint: str) -> GitHubPayload:
        """Fetch and validate one JSON response without retaining its raw body."""
        if not endpoint.startswith("/") or endpoint.startswith("//"):
            raise ValueError("GitHub endpoint must be a relative API path")
        url = f"{self._api_base_url}{endpoint}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "sdlc-governance-engine",
        }
        try:
            response = self._transport.get(
                url,
                headers=headers,
                timeout_seconds=self._timeout_seconds,
            )
        except (OSError, TimeoutError, URLError) as error:
            evidence = _hash_evidence(endpoint, f"transport-error:{type(error).__name__}".encode())
            raise GitHubAPIError(
                endpoint=endpoint,
                status_code=None,
                evidence=evidence,
                reason="GitHub API request was unavailable",
            ) from error
        evidence = _hash_evidence(endpoint, response.body)
        if response.status_code < 200 or response.status_code >= 300:
            raise GitHubAPIError(
                endpoint=endpoint,
                status_code=response.status_code,
                evidence=evidence,
                reason=f"GitHub API returned HTTP {response.status_code}",
            )
        try:
            data = json.loads(response.body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GitHubAPIError(
                endpoint=endpoint,
                status_code=response.status_code,
                evidence=evidence,
                reason="GitHub API returned invalid JSON",
            ) from error
        if not isinstance(data, (dict, list)):
            raise GitHubAPIError(
                endpoint=endpoint,
                status_code=response.status_code,
                evidence=evidence,
                reason="GitHub API response must be a JSON object or array",
            )
        return GitHubPayload(data=data, evidence=(evidence,))


class GitHubSourceControlAdapter:
    """Translate GitHub REST payloads into vendor-neutral source-control contracts."""

    provider_name: ProviderName = "github"

    def __init__(self, client: GitHubRestClient) -> None:
        self._client = client

    def get_pull_request(self, repository: str, pull_number: int) -> ConnectorPayload:
        owner, name = _repository_parts(repository)
        return _normalize_payload(self._client.get_pull_request(owner, name, pull_number))

    def get_branch_protection(self, repository: str, branch: str) -> ConnectorPayload:
        owner, name = _repository_parts(repository)
        return _normalize_payload(self._client.get_branch_protection(owner, name, branch))

    def get_commit(self, repository: str, revision: str) -> ConnectorPayload:
        owner, name = _repository_parts(repository)
        return _normalize_payload(self._client.get_commit(owner, name, revision))


class GitHubCIAdapter:
    """Read GitHub Actions check runs through the neutral CI connector contract."""

    provider_name: ProviderName = "github"

    def __init__(self, client: GitHubRestClient) -> None:
        self._client = client

    def get_check_runs(self, repository: str, revision: str) -> ConnectorPayload:
        owner, name = _repository_parts(repository)
        return _normalize_payload(self._client.get_check_runs(owner, name, revision))


class GitHubIssueWriter(Protocol):
    """Write boundary for a separately authorized GitHub Issues integration."""

    def create_issue(self, repository: str, issue: IssueRequest) -> ConnectorPayload:
        """Create an issue and return normalized provider evidence."""


class GitHubIssueTrackerAdapter:
    """Adapt an injected, authorized GitHub Issues writer to the neutral interface."""

    provider_name: ProviderName = "github"

    def __init__(self, writer: GitHubIssueWriter) -> None:
        self._writer = writer

    def create_issue(self, repository: str, issue: IssueRequest) -> ConnectorPayload:
        _repository_parts(repository)
        return self._writer.create_issue(repository, issue)


def github_connector_set(
    client: GitHubRestClient,
    issue_tracker: IssueTrackerConnector,
    scanners: Mapping[str, ScannerConnector],
) -> ConnectorSet:
    """Compose GitHub read connectors with injected issues and scanner adapters."""
    source_control: SourceControlConnector = GitHubSourceControlAdapter(client)
    ci: CIConnector = GitHubCIAdapter(client)
    return ConnectorSet(
        provider_name="github",
        source_control=source_control,
        ci=ci,
        issue_tracker=issue_tracker,
        scanners=scanners,
    )


def _normalize_payload(payload: GitHubPayload) -> ConnectorPayload:
    return ConnectorPayload(
        data=payload.data,
        evidence=tuple(
            ConnectorEvidence(locator=item.endpoint, content_hash=item.content_hash)
            for item in payload.evidence
        ),
    )


def _repository_parts(repository: str) -> tuple[str, str]:
    parts = repository.split("/")
    if len(parts) != 2 or any(not part or part in {".", ".."} for part in parts):
        raise ValueError("repository must be a single owner/name pair")
    return parts[0], parts[1]


def _segment(value: str) -> str:
    """Validate a path segment before URL encoding it."""
    if not value or value in {".", ".."} or "/" in value or "\\" in value:
        raise ValueError("GitHub owner and repository must be single path segments")
    return quote(value, safe="")


def _validate_pull_number(pull_number: int) -> None:
    if isinstance(pull_number, bool) or pull_number < 1:
        raise ValueError("pull_number must be a positive integer")


def _with_page(endpoint: str, page: int) -> str:
    parsed = urlparse(endpoint)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query.update({"per_page": str(_PAGE_SIZE), "page": str(page)})
    return urlunparse(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            parsed.params,
            urlencode(query),
            parsed.fragment,
        )
    )


def _hash_evidence(endpoint: str, body: bytes) -> GitHubEvidence:
    digest = hashlib.sha256(body).hexdigest()
    return GitHubEvidence(endpoint=endpoint, content_hash=f"sha256:{digest}")


def _payload_error(
    endpoint: str,
    evidence: GitHubEvidence,
    reason: str,
) -> GitHubAPIError:
    return GitHubAPIError(
        endpoint=endpoint,
        status_code=None,
        evidence=evidence,
        reason=reason,
    )
