"""Deterministic control-owner, CODEOWNERS, then role notification routing. @req REQ-015"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from fnmatch import fnmatchcase
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.notify.channels import NotificationRecipient

NotificationCategory = Literal["security", "release", "compliance", "infrastructure", "general"]


class CodeOwnerRule(BaseModel):
    """Ordered repository CODEOWNERS pattern and configured delivery targets."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    pattern: str = Field(min_length=1, max_length=1000)
    recipients: tuple[NotificationRecipient, ...] = Field(min_length=1)


class NotificationRoutingError(LookupError):
    """Raised when a blocking control has no accountable notification target."""


class NotificationRouter:
    """Resolve recipients using control owner, last matching CODEOWNERS, then role."""

    def __init__(
        self,
        *,
        control_owners: Mapping[str, Sequence[NotificationRecipient]],
        codeowners: Sequence[CodeOwnerRule],
        role_routes: Mapping[NotificationCategory, Sequence[NotificationRecipient]],
    ) -> None:
        self._control_owners = {key: tuple(value) for key, value in control_owners.items()}
        self._codeowners = tuple(codeowners)
        self._role_routes = {key: tuple(value) for key, value in role_routes.items()}

    def route(
        self,
        *,
        control_ids: Sequence[str],
        file_paths: Sequence[str],
        category: NotificationCategory,
    ) -> tuple[NotificationRecipient, ...]:
        """Return deduplicated targets by the documented routing precedence."""
        owners = tuple(
            recipient
            for control_id in control_ids
            for recipient in self._control_owners.get(control_id, ())
        )
        if owners:
            return _deduplicate(owners)

        codeowner_targets: list[NotificationRecipient] = []
        for path in file_paths:
            normalized_path = path.replace("\\", "/")
            if (
                not normalized_path
                or normalized_path.startswith("/")
                or ".." in normalized_path.split("/")
            ):
                raise ValueError("notification paths must be repository-relative")
            for rule in reversed(self._codeowners):
                if fnmatchcase(normalized_path, rule.pattern.lstrip("/")):
                    codeowner_targets.extend(rule.recipients)
                    break
        if codeowner_targets:
            return _deduplicate(tuple(codeowner_targets))

        role_targets = self._role_routes.get(category, ())
        if role_targets:
            return _deduplicate(role_targets)
        raise NotificationRoutingError(
            f"no control owner, CODEOWNERS owner, or role route for {category}"
        )


def _deduplicate(
    recipients: Sequence[NotificationRecipient],
) -> tuple[NotificationRecipient, ...]:
    unique: dict[tuple[str, str, str], NotificationRecipient] = {}
    for recipient in recipients:
        key = (recipient.principal_id, recipient.channel, recipient.destination)
        unique[key] = recipient
    return tuple(unique[key] for key in sorted(unique))
