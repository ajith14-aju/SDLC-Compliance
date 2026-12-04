"""YAML-driven deterministic event routing. @req REQ-018"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.orchestrator.contracts import Event, EventType


class RouteRule(BaseModel):
    """One ordered routing rule; all declared conditions must match."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    event_types: tuple[EventType, ...] = Field(min_length=1)
    tier: Literal["fast", "full"]
    stages: tuple[str, ...] = ()
    councils: tuple[str, ...] = ()
    target_branches: tuple[str, ...] = ()
    release_candidate: bool | None = None
    audit: bool | None = None

    def matches(self, event: Event) -> bool:
        """Return whether this rule applies to the event."""
        return (
            event.event_type in self.event_types
            and (not self.target_branches or event.target_branch in self.target_branches)
            and (
                self.release_candidate is None or event.release_candidate == self.release_candidate
            )
            and (self.audit is None or event.audit == self.audit)
        )


class RoutingFile(BaseModel):
    """Validated routing YAML structure."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rules: tuple[RouteRule, ...] = Field(min_length=1)
    stage_councils: dict[str, tuple[str, ...]]


class Route(BaseModel):
    """Resolved routing decision for one event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_name: str
    tier: Literal["fast", "full"]
    stages: tuple[str, ...]
    council_ids: tuple[str, ...]


class RuleEngine:
    """Route events using an explicitly ordered YAML table."""

    def __init__(self, routing: RoutingFile) -> None:
        self._routing = routing
        known_stages = set(routing.stage_councils)
        for rule in routing.rules:
            unknown_stages = set(rule.stages) - known_stages
            if unknown_stages:
                raise ValueError(
                    f"routing rule {rule.name} references unknown stages: "
                    f"{', '.join(sorted(unknown_stages))}"
                )
            if not rule.stages and not rule.councils:
                raise ValueError(f"routing rule {rule.name} does not select any councils")
        if any(not council_ids for council_ids in routing.stage_councils.values()):
            raise ValueError("every configured stage must route to at least one council")

    @classmethod
    def from_yaml(cls, path: Path) -> RuleEngine:
        """Load and validate routing rules from a YAML file."""
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("orchestration YAML must contain a mapping")
        routing = {key: data[key] for key in ("rules", "stage_councils")}
        return cls(RoutingFile.model_validate(routing))

    def route(self, event: Event) -> Route:
        """Select the first matching rule and resolve its stage councils."""
        for rule in self._routing.rules:
            if not rule.matches(event):
                continue
            council_ids = list(rule.councils)
            for stage in rule.stages:
                try:
                    council_ids.extend(self._routing.stage_councils[stage])
                except KeyError as error:
                    raise ValueError(
                        f"routing rule {rule.name} references unknown stage {stage}"
                    ) from error
            return Route(
                rule_name=rule.name,
                tier=rule.tier,
                stages=rule.stages,
                council_ids=tuple(dict.fromkeys(council_ids)),
            )
        raise ValueError(f"no routing rule matches event type {event.event_type}")
