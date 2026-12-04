"""Verified GitHub OAuth, contributor, and linked-account identity resolution. @req REQ-014"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.identity.principals import Principal, PrincipalType

GitHubAccountType = Literal["User", "Bot", "Organization"]
IdentitySource = Literal[
    "oauth_session",
    "pull_request_author",
    "commit_author",
    "co_author",
    "squash_merge",
]


class GitHubAccountEvidence(BaseModel):
    """Verified GitHub API account ID; supplied display names/emails are not accepted."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_id: int = Field(gt=0)
    account_type: GitHubAccountType
    source: IdentitySource
    verified: bool


class LinkedIdentityRecord(BaseModel):
    """Reviewed link between distinct issuer/subject identities."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    principal_ids: tuple[str, ...] = Field(min_length=2)
    reviewed_by_principal_id: str = Field(min_length=1, max_length=500)
    evidence_ref: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    expires_at: datetime | None = None
    status: Literal["approved", "pending", "revoked"]

    @model_validator(mode="after")
    def validate_link(self) -> LinkedIdentityRecord:
        if len(set(self.principal_ids)) < 2:
            raise ValueError("identity link must join at least two distinct principals")
        if self.reviewed_by_principal_id in self.principal_ids:
            raise ValueError("identity link reviewer must be independent")
        if self.expires_at is not None and (
            self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None
        ):
            raise ValueError("identity link expiry must include a timezone")
        return self


class IdentityResolution(BaseModel):
    """Resolved author set, or explicit unresolved sources that deny approval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal_ids: tuple[str, ...]
    unresolved_sources: tuple[str, ...] = ()

    @property
    def resolved(self) -> bool:
        """Return whether every supplied source was mapped to a verified principal."""
        return not self.unresolved_sources and bool(self.principal_ids)


class IdentityResolver:
    """Resolve immutable GitHub account IDs through a trusted principal directory."""

    def __init__(
        self,
        accounts: Mapping[int, Principal],
        links: Sequence[LinkedIdentityRecord] = (),
    ) -> None:
        if any(isinstance(account_id, bool) or account_id < 1 for account_id in accounts):
            raise ValueError("GitHub account IDs must be positive integers")
        self._accounts = dict(accounts)
        self._links = tuple(links)
        known_ids = {principal.principal_id for principal in self._accounts.values()}
        for link in self._links:
            if not set(link.principal_ids).issubset(known_ids):
                raise ValueError("linked identities must exist in the verified principal directory")

    def resolve_github_account(
        self,
        account: GitHubAccountEvidence,
    ) -> Principal | None:
        """Resolve the OAuth/API subject; bots remain typed bots, never humans."""
        if not account.verified:
            return None
        principal = self._accounts.get(account.account_id)
        if principal is None:
            return None
        expected_type: PrincipalType
        if account.account_type == "User":
            expected_type = "human"
        elif account.account_type == "Bot":
            expected_type = "bot"
        else:
            expected_type = "service_account"
        if principal.principal_type != expected_type:
            return None
        return principal

    def resolve_oauth_session(
        self,
        account: GitHubAccountEvidence,
        *,
        authenticated_at: datetime,
        token_expires_at: datetime,
        now: datetime,
    ) -> Principal | None:
        """Resolve a local session only when its verified OAuth token is live."""
        _require_aware_times(authenticated_at, token_expires_at, now)
        if authenticated_at > now or token_expires_at <= now or account.source != "oauth_session":
            return None
        return self.resolve_github_account(account)

    def resolve_author_set(
        self,
        *,
        pull_request_author: GitHubAccountEvidence | None,
        commit_authors: Sequence[GitHubAccountEvidence] = (),
        co_authors: Sequence[GitHubAccountEvidence] = (),
        squash_merge_authors: Sequence[GitHubAccountEvidence] = (),
        now: datetime,
    ) -> IdentityResolution:
        """Resolve PR, commit, co-author, and squash-merge actors for separation of duties."""
        _require_aware_times(now)
        evidence = (
            *((pull_request_author,) if pull_request_author is not None else ()),
            *commit_authors,
            *co_authors,
            *squash_merge_authors,
        )
        unresolved: list[str] = []
        principal_ids: set[str] = set()
        for account in evidence:
            principal = self.resolve_github_account(account)
            if principal is None:
                unresolved.append(account.source)
                continue
            principal_ids.update(self.alias_group(principal.principal_id, now=now))
        if pull_request_author is None:
            unresolved.append("pull_request_author")
        if not commit_authors:
            unresolved.append("commit_author")
        return IdentityResolution(
            principal_ids=tuple(sorted(principal_ids)),
            unresolved_sources=tuple(sorted(set(unresolved))),
        )

    def alias_group(self, principal_id: str, *, now: datetime) -> frozenset[str]:
        """Return the transitive approved account-link group for one principal."""
        _require_aware_times(now)
        group = {principal_id}
        changed = True
        while changed:
            changed = False
            for link in self._links:
                if link.status != "approved" or (
                    link.expires_at is not None and link.expires_at <= now
                ):
                    continue
                members = set(link.principal_ids)
                if group.intersection(members) and not members.issubset(group):
                    group.update(members)
                    changed = True
        return frozenset(group)


def github_principal_id(account_id: int) -> str:
    """Build the canonical ID from a verified GitHub OAuth numeric subject."""
    if isinstance(account_id, bool) or account_id < 1:
        raise ValueError("GitHub account ID must be a positive integer")
    return f"github:https://github.com#{account_id}"


def _require_aware_times(*values: datetime) -> None:
    if any(value.tzinfo is None or value.utcoffset() is None for value in values):
        raise ValueError("identity timestamps must include a timezone")
