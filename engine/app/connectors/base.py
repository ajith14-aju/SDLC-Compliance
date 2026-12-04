"""Vendor-neutral source-control, CI, issue, and scanner connector contracts. @req REQ-006"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

ProviderName = Literal["github", "gitlab", "jenkins", "azure_devops"]


class ConnectorEvidence(BaseModel):
    """Content address for data returned by a connector."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    locator: str = Field(min_length=1, max_length=2000)
    content_hash: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")


class ConnectorPayload(BaseModel):
    """Normalized API response and reproducible evidence references."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    data: dict[str, object] | list[object]
    evidence: tuple[ConnectorEvidence, ...] = Field(min_length=1)


class CheckRunRequest(BaseModel):
    """Normalized result that a CI provider publishes as a check run."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    head_sha: str = Field(pattern=r"^[0-9a-fA-F]{40,64}$")
    status: Literal["queued", "in_progress", "completed"]
    conclusion: (
        Literal["success", "failure", "neutral", "cancelled", "timed_out", "action_required"] | None
    ) = None
    title: str = Field(min_length=1, max_length=500)
    summary: str = Field(min_length=1, max_length=4000)


class IssueRequest(BaseModel):
    """Normalized issue content; vendor SDK types stay inside connector adapters."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    title: str = Field(min_length=1, max_length=256)
    body: str = Field(min_length=1, max_length=10000)
    labels: tuple[str, ...] = ()
    owner_principal_id: str | None = Field(default=None, max_length=500)


class SourceControlConnector(Protocol):
    """Read source-control metadata used by deterministic governance."""

    provider_name: ProviderName

    def get_pull_request(self, repository: str, pull_number: int) -> ConnectorPayload:
        """Return a normalized pull-request snapshot and evidence."""

    def get_branch_protection(self, repository: str, branch: str) -> ConnectorPayload:
        """Return branch protection or ruleset configuration and evidence."""

    def get_commit(self, repository: str, revision: str) -> ConnectorPayload:
        """Return commit authorship and metadata from the provider's source of record."""


class CIConnector(Protocol):
    """Read CI evidence; authoritative check publication is the CI job itself."""

    provider_name: ProviderName

    def get_check_runs(self, repository: str, revision: str) -> ConnectorPayload:
        """Return CI check runs for one immutable commit."""


class IssueTrackerConnector(Protocol):
    """Create and update remediation records without vendor objects escaping."""

    provider_name: ProviderName

    def create_issue(self, repository: str, issue: IssueRequest) -> ConnectorPayload:
        """Create a remediation issue and return its provider reference."""


class ScannerConnector(Protocol):
    """Wrap deterministic scanners behind one vendor-neutral report contract."""

    scanner_name: str

    def scan(self, repository: Path, base: str, head: str) -> Mapping[str, object]:
        """Run one scanner and return parsed SARIF."""


@dataclass(frozen=True, slots=True)
class ConnectorSet:
    """Injected connector composition; councils receive normalized contracts only."""

    provider_name: ProviderName
    source_control: SourceControlConnector
    ci: CIConnector
    issue_tracker: IssueTrackerConnector
    scanners: Mapping[str, ScannerConnector]


class ConnectorNotConfigured(RuntimeError):
    """Raised when an intentionally unimplemented provider operation is requested."""


class _UnavailableSourceControl:
    def __init__(self, provider: ProviderName) -> None:
        self.provider_name = provider

    def get_pull_request(self, repository: str, pull_number: int) -> ConnectorPayload:
        del repository, pull_number
        raise ConnectorNotConfigured(f"{self.provider_name} source-control connector is a stub")

    def get_branch_protection(self, repository: str, branch: str) -> ConnectorPayload:
        del repository, branch
        raise ConnectorNotConfigured(f"{self.provider_name} source-control connector is a stub")

    def get_commit(self, repository: str, revision: str) -> ConnectorPayload:
        del repository, revision
        raise ConnectorNotConfigured(f"{self.provider_name} source-control connector is a stub")


class _UnavailableCI:
    def __init__(self, provider: ProviderName) -> None:
        self.provider_name = provider

    def get_check_runs(self, repository: str, revision: str) -> ConnectorPayload:
        del repository, revision
        raise ConnectorNotConfigured(f"{self.provider_name} CI connector is a stub")

    def publish_check(self, repository: str, result: CheckRunRequest) -> ConnectorPayload:
        del repository, result
        raise ConnectorNotConfigured(f"{self.provider_name} CI connector is a stub")


class _UnavailableIssueTracker:
    def __init__(self, provider: ProviderName) -> None:
        self.provider_name = provider

    def create_issue(self, repository: str, issue: IssueRequest) -> ConnectorPayload:
        del repository, issue
        raise ConnectorNotConfigured(f"{self.provider_name} issue tracker connector is a stub")


def connector_stub(provider: ProviderName) -> ConnectorSet:
    """Build explicit unconfigured capabilities for a provider integration stub."""
    unavailable_scanner = _UnavailableScanner(provider)
    scanners: dict[str, ScannerConnector] = {str(provider): unavailable_scanner}
    return ConnectorSet(
        provider_name=provider,
        source_control=_UnavailableSourceControl(provider),
        ci=_UnavailableCI(provider),
        issue_tracker=_UnavailableIssueTracker(provider),
        scanners=scanners,
    )


class _UnavailableScanner:
    def __init__(self, provider: ProviderName) -> None:
        self.scanner_name: str = provider

    def scan(self, repository: Path, base: str, head: str) -> Mapping[str, object]:
        del repository, base, head
        raise ConnectorNotConfigured(f"{self.scanner_name} scanner connector is a stub")
