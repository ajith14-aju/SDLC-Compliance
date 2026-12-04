"""GitHub App check/comment publishing behind egress and token-provider interfaces. @req REQ-031"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from threading import RLock
from typing import Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import BaseModel, ConfigDict

from app.egress.classify import RepositoryLabel
from app.egress.gate import EgressDecision, EgressGate, EgressRequest
from app.egress.minimal_payload import MinimalFinding
from app.gates.service import GateTransitionReport


class GitHubAppAPIError(RuntimeError):
    """Sanitized GitHub App API failure; response bodies and credentials are omitted."""


_SHA_PATTERN = re.compile(r"^(?i:[a-f0-9]{40}|[a-f0-9]{64})$")


class GitHubAppTokenProvider(Protocol):
    """Server credential adapter; private keys and installation tokens stay outside this client."""

    def installation_token(self, repository: str) -> str:
        """Return a short-lived installation token with checks:write and pull-requests:write."""


class GitHubInstallationResolver(Protocol):
    """Trusted configuration lookup for the installation that owns a repository."""

    def installation_id(self, repository: str) -> int:
        """Return a positive GitHub App installation ID for an authorized repository."""


class GitHubAppTransport(Protocol):
    """Minimal HTTP operation required by server-side GitHub App integration."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> tuple[int, bytes]:
        """Make one HTTPS request and return status and bounded response bytes."""


class UrllibGitHubAppTransport:
    """Standard-library transport with bounded response reads and no payload logging."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str],
        body: bytes,
        timeout_seconds: float,
    ) -> tuple[int, bytes]:
        request = Request(url, data=body, headers=dict(headers), method=method)
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                return response.status, response.read(64_001)
        except HTTPError as error:
            return error.code, error.read(64_001)
        except (URLError, TimeoutError, OSError) as error:
            raise GitHubAppAPIError("GitHub App API is unavailable") from error


class GitHubAppInstallationTokenProvider:
    """Mint short-lived App JWTs and cache installation tokens only in process memory."""

    def __init__(
        self,
        app_id: int,
        private_key_pem: bytes,
        installations: GitHubInstallationResolver,
        *,
        transport: GitHubAppTransport | None = None,
        api_base_url: str = "https://api.github.com",
        now_provider: Callable[[], datetime] | None = None,
    ) -> None:
        if isinstance(app_id, bool) or app_id < 1:
            raise ValueError("GitHub App ID must be positive")
        parsed = urlparse(api_base_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError("GitHub API base must be an HTTPS URL without query or fragment")
        loaded_key = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(loaded_key, rsa.RSAPrivateKey):
            raise ValueError("GitHub App requires an RSA private key")
        self._app_id = app_id
        self._private_key = loaded_key
        self._installations = installations
        self._transport = transport or UrllibGitHubAppTransport()
        self._api_base = api_base_url.rstrip("/")
        self._now_provider = now_provider or (lambda: datetime.now(UTC))
        self._tokens: dict[int, tuple[str, datetime]] = {}
        self._lock = RLock()

    def installation_token(self, repository: str) -> str:
        """Resolve installation, mint/cache token, and never write credentials to disk."""
        installation_id = self._installations.installation_id(repository)
        if isinstance(installation_id, bool) or installation_id < 1:
            raise ValueError("GitHub App installation ID must be positive")
        now = self._now()
        with self._lock:
            cached = self._tokens.get(installation_id)
            if cached is not None and cached[1] > now + timedelta(minutes=2):
                return cached[0]
            jwt = self._app_jwt(now)
            response_body = json.dumps(
                {"permissions": {"checks": "write", "issues": "write", "pull_requests": "write"}},
                separators=(",", ":"),
            ).encode("utf-8")
            status, body = self._transport.request(
                "POST",
                f"{self._api_base}/app/installations/{installation_id}/access_tokens",
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {jwt}",
                    "Content-Type": "application/json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "sdlc-governance-engine",
                },
                body=response_body,
                timeout_seconds=10.0,
            )
            if status < 200 or status >= 300 or len(body) > 64_000:
                raise GitHubAppAPIError(
                    f"GitHub installation token endpoint returned HTTP {status}"
                )
            try:
                payload = json.loads(body)
                token = payload["token"]
                expires_at = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
            except (
                KeyError,
                TypeError,
                AttributeError,
                UnicodeDecodeError,
                json.JSONDecodeError,
                ValueError,
            ) as error:
                raise GitHubAppAPIError(
                    "GitHub installation token response is malformed"
                ) from error
            if (
                not isinstance(token, str)
                or not token
                or any(character.isspace() for character in token)
                or expires_at.tzinfo is None
                or expires_at.utcoffset() is None
                or expires_at <= now
            ):
                raise GitHubAppAPIError("GitHub installation token response is invalid")
            self._tokens[installation_id] = (token, expires_at)
            return token

    def _app_jwt(self, now: datetime) -> str:
        issued_at = int(now.timestamp()) - 60
        expires_at = int(now.timestamp()) + 9 * 60
        header = _base64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")))
        claims = _base64url(
            json.dumps(
                {"iss": self._app_id, "iat": issued_at, "exp": expires_at},
                separators=(",", ":"),
            )
        )
        unsigned = f"{header}.{claims}".encode("ascii")
        signature = self._private_key.sign(unsigned, padding.PKCS1v15(), hashes.SHA256())
        return f"{header}.{claims}.{_base64url(signature)}"

    def _now(self) -> datetime:
        value = self._now_provider()
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("GitHub App token clock must return an aware datetime")
        return value


class GitHubAppRestClient:
    """Write-only checks/comments REST adapter using injected installation credentials."""

    def __init__(
        self,
        tokens: GitHubAppTokenProvider,
        *,
        transport: GitHubAppTransport | None = None,
        api_base_url: str = "https://api.github.com",
        timeout_seconds: float = 10.0,
    ) -> None:
        parsed = urlparse(api_base_url)
        if parsed.scheme != "https" or not parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError("GitHub API base must be an HTTPS URL without query or fragment")
        if timeout_seconds <= 0:
            raise ValueError("GitHub API timeout must be positive")
        self._tokens = tokens
        self._transport = transport or UrllibGitHubAppTransport()
        self._api_base = api_base_url.rstrip("/")
        self._timeout_seconds = timeout_seconds

    def create_check_run(
        self,
        repository: str,
        *,
        name: str,
        head_sha: str,
        external_id: str,
        conclusion: Literal["success", "failure", "neutral"],
        title: str,
        summary: str,
    ) -> str:
        """Publish the server result as a stable, required GitHub check run."""
        if not _SHA_PATTERN.fullmatch(head_sha):
            raise ValueError("check-run head must be a full Git commit SHA")
        if not name.strip() or not external_id.strip() or not title.strip() or not summary.strip():
            raise ValueError("check-run name, ID, title, and summary are required")
        body = {
            "name": name,
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "external_id": external_id,
            "output": {"title": title, "summary": summary},
        }
        data = self._post(f"/repos/{_repository_path(repository)}/check-runs", repository, body)
        identifier = data.get("id")
        if isinstance(identifier, bool) or not isinstance(identifier, int) or identifier < 1:
            raise GitHubAppAPIError("GitHub returned an invalid check-run ID")
        return str(identifier)

    def create_pr_comment(self, repository: str, pull_number: int, body: str) -> str:
        """Post only the egress-approved summary to a pull request."""
        if pull_number < 1:
            raise ValueError("pull request number must be positive")
        data = self._post(
            f"/repos/{_repository_path(repository)}/issues/{pull_number}/comments",
            repository,
            {"body": body},
        )
        identifier = data.get("id")
        if isinstance(identifier, bool) or not isinstance(identifier, int) or identifier < 1:
            raise GitHubAppAPIError("GitHub returned an invalid comment ID")
        return str(identifier)

    def _post(
        self,
        endpoint: str,
        repository: str,
        payload: Mapping[str, object],
    ) -> dict[str, object]:
        token = self._tokens.installation_token(repository)
        if not token or any(character.isspace() for character in token):
            raise ValueError("installation token provider returned an invalid token")
        try:
            encoded = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise ValueError("GitHub App request payload is not JSON serializable") from error
        status, response_body = self._transport.request(
            "POST",
            self._api_base + endpoint,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "sdlc-governance-engine",
            },
            body=encoded,
            timeout_seconds=self._timeout_seconds,
        )
        if status < 200 or status >= 300 or len(response_body) > 64_000:
            raise GitHubAppAPIError(f"GitHub App API returned HTTP {status}")
        try:
            parsed = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise GitHubAppAPIError("GitHub App API returned invalid JSON") from error
        if not isinstance(parsed, dict):
            raise GitHubAppAPIError("GitHub App API response must be an object")
        return parsed


class GitHubPublicationResult(BaseModel):
    """Check/comment publication receipts with the egress decision attached."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    egress: EgressDecision
    check_run_id: str | None = None
    comment_id: str | None = None


class GitHubAppPublisher:
    """Publish a gate result only after the egress gate approves its summary projection."""

    CHECK_NAME = "SDLC Governance / sdlc-check"

    def __init__(
        self,
        api: GitHubAppRestClient,
        egress: EgressGate,
        *,
        repository_label: RepositoryLabel,
        zero_retention_terms_verified: bool,
    ) -> None:
        self._api = api
        self._egress = egress
        self._repository_label = repository_label
        self._zero_retention_terms_verified = zero_retention_terms_verified

    def publish(
        self,
        report: GateTransitionReport,
        *,
        repository: str,
        head_sha: str,
        pull_number: int | None,
    ) -> GitHubPublicationResult:
        """Publish a required check and optional PR comment from minimal gate evidence."""
        if any(
            not control.details or not control.details[0].strip() for control in report.controls
        ):
            raise ValueError("each GitHub-published control requires an explanation")
        minimal_findings = tuple(
            MinimalFinding(
                finding_id=f"gate:{report.run_id}:{control.control_id}",
                control_id=control.control_id,
                severity="high" if control.action == "Block" else "info",
                file_line=f"control:{control.control_id}",
                explanation=f"{control.title}: {control.details[0]}",
                gate_status="pass" if control.passed else "fail",
            )
            for control in report.controls
        )
        if not minimal_findings:
            raise ValueError("cannot publish a GitHub gate result without control evidence")
        decision = self._egress.prepare(
            EgressRequest(
                request_id=f"github-publish:{report.run_id}",
                consumer="pr_comment",
                repository_label=self._repository_label,
                payload={"run_id": report.run_id, "authority": report.authority},
                findings=minimal_findings,
                zero_retention_terms_verified=self._zero_retention_terms_verified,
            )
        )
        if not decision.allowed or not isinstance(decision.payload, dict):
            return GitHubPublicationResult(egress=decision)

        approved_findings = decision.payload.get("findings")
        if not isinstance(approved_findings, list):
            raise ValueError("egress-approved GitHub comment has an invalid schema")
        summaries = tuple(MinimalFinding.model_validate(item) for item in approved_findings)
        lines: list[str] = [
            f"{report.authority}: {report.decision} ({report.transition}).",
            f"Run: {report.run_id}",
        ]
        for item in summaries:
            lines.append(f"{item.control_id}: {item.gate_status} - {item.explanation}")
        summary = "\n".join(lines)
        conclusion: Literal["success", "failure", "neutral"] = (
            "failure" if report.decision == "Block" else "success"
        )
        check_run_id = self._api.create_check_run(
            repository,
            name=self.CHECK_NAME,
            head_sha=head_sha,
            external_id=f"{report.run_id}:{report.transition}",
            conclusion=conclusion,
            title=f"Governance {report.decision}",
            summary=summary,
        )
        comment_id = (
            self._api.create_pr_comment(repository, pull_number, summary)
            if pull_number is not None
            else None
        )
        return GitHubPublicationResult(
            egress=decision,
            check_run_id=check_run_id,
            comment_id=comment_id,
        )


def _repository_path(repository: str) -> str:
    parts = repository.split("/")
    if len(parts) != 2 or any(not part or part in {".", ".."} for part in parts):
        raise ValueError("repository must be a single owner/name pair")
    return "/".join(quote(part, safe="") for part in parts)


def _base64url(value: bytes | str) -> str:
    encoded = base64.urlsafe_b64encode(value if isinstance(value, bytes) else value.encode("utf-8"))
    return encoded.rstrip(b"=").decode("ascii")
