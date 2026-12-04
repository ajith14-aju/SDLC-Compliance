"""Validated SARIF rule-to-control catalog mapping. @req REQ-004"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator


class MappingError(ValueError):
    """Raised when a scanner mapping file cannot be loaded or validated."""


class ScannerControlMappings(BaseModel):
    """Versioned exact mappings, optionally qualified by scanner tool name."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = Field(default=1, ge=1)
    rules: dict[str, str] = Field(min_length=1)

    @field_validator("rules")
    @classmethod
    def validate_rule_mappings(cls, value: dict[str, str]) -> dict[str, str]:
        for rule_key, control_id in value.items():
            if not rule_key.strip():
                raise ValueError("rule mapping keys must be non-empty")
            if not control_id.startswith("CTRL-"):
                raise ValueError(
                    f"mapping target must use the control catalog namespace: {control_id}"
                )
        return value

    @classmethod
    def from_yaml(cls, path: Path) -> ScannerControlMappings:
        """Parse a local YAML control mapping file without network access."""
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as error:
            raise MappingError(f"cannot load scanner mapping {path}: {error}") from error
        if not isinstance(data, dict):
            raise MappingError("scanner mapping YAML must contain a mapping")
        try:
            return cls.model_validate(data)
        except ValueError as error:
            raise MappingError(f"invalid scanner mapping {path}: {error}") from error

    def resolve(self, tool_name: str, rule_id: str | None) -> str | None:
        """Resolve a tool-qualified key first, then a shared rule ID."""
        if rule_id is None:
            return None
        mapped = self.rules.get(f"{tool_name}:{rule_id}") or self.rules.get(rule_id)
        if mapped is not None:
            return mapped
        tool_prefix = f"{tool_name.casefold()}:"
        tool_mappings = {
            key.split(":", maxsplit=1)[1]: control_id
            for key, control_id in self.rules.items()
            if key.casefold().startswith(tool_prefix)
        }
        return tool_mappings.get(rule_id, tool_mappings.get("*"))
