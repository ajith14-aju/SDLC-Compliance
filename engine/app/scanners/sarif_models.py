"""Tolerant SARIF 2.1.0 Pydantic models and parser. @req REQ-004"""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class SarifError(ValueError):
    """Raised when a report cannot be interpreted as SARIF 2.1.0."""


class SarifMessage(BaseModel):
    """SARIF message with common scanner string shorthand accepted."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    text: str | None = None
    markdown: str | None = None

    @model_validator(mode="before")
    @classmethod
    def accept_string_message(cls, value: object) -> object:
        if isinstance(value, str):
            return {"text": value}
        return value


class SarifArtifactLocation(BaseModel):
    """SARIF artifact URI with support for common `path` aliases."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    uri: str | None = None
    uri_base_id: str | None = Field(default=None, alias="uriBaseId")
    index: int | None = None

    @model_validator(mode="before")
    @classmethod
    def accept_path_alias(cls, value: object) -> object:
        if isinstance(value, dict) and "uri" not in value and isinstance(value.get("path"), str):
            return {**value, "uri": value["path"]}
        return value


class SarifRegion(BaseModel):
    """Physical source span; end-only regions are normalized to their first line."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    start_line: int | None = Field(default=None, alias="startLine", ge=1)
    end_line: int | None = Field(default=None, alias="endLine", ge=1)
    snippet: dict[str, Any] | None = None

    @model_validator(mode="before")
    @classmethod
    def accept_line_alias(cls, value: object) -> object:
        if isinstance(value, dict):
            normalized = dict(value)
            if "startLine" not in normalized and "line" in normalized:
                normalized["startLine"] = normalized["line"]
            if "startLine" not in normalized and "endLine" in normalized:
                normalized["startLine"] = normalized["endLine"]
            return normalized
        return value


class SarifPhysicalLocation(BaseModel):
    """SARIF physical location."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    artifact_location: SarifArtifactLocation | None = Field(default=None, alias="artifactLocation")
    region: SarifRegion | None = None


class SarifLocation(BaseModel):
    """SARIF result location."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    physical_location: SarifPhysicalLocation | None = Field(default=None, alias="physicalLocation")


class SarifRule(BaseModel):
    """SARIF rule definition used to resolve results that provide only ruleIndex."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    rule_id: str = Field(alias="id", min_length=1)
    properties: dict[str, Any] = Field(default_factory=dict)


class SarifDriver(BaseModel):
    """SARIF tool driver identity and optional rule table."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    name: str = Field(default="unknown-tool", min_length=1)
    rules: tuple[SarifRule, ...] = ()


class SarifTool(BaseModel):
    """SARIF tool descriptor."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    driver: SarifDriver = Field(default_factory=SarifDriver)

    @model_validator(mode="before")
    @classmethod
    def accept_tool_name_shorthand(cls, value: object) -> object:
        if isinstance(value, str):
            return {"driver": {"name": value}}
        if isinstance(value, dict) and isinstance(value.get("driver"), str):
            return {**value, "driver": {"name": value["driver"]}}
        return value


class SarifResult(BaseModel):
    """Tolerant result model; tool-specific SARIF extensions are preserved."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    rule_id: str | None = Field(default=None, alias="ruleId")
    rule_index: int | None = Field(default=None, alias="ruleIndex", ge=0)
    level: Literal["error", "warning", "note", "none"] = "warning"
    message: SarifMessage = Field(default_factory=SarifMessage)
    locations: tuple[SarifLocation, ...] = ()
    fingerprints: dict[str, str] = Field(default_factory=dict)
    partial_fingerprints: dict[str, str] = Field(default_factory=dict, alias="partialFingerprints")
    properties: dict[str, Any] = Field(default_factory=dict)
    code_flows: tuple[Any, ...] = Field(default_factory=tuple, alias="codeFlows")

    @model_validator(mode="before")
    @classmethod
    def accept_tool_quirks(cls, value: object) -> object:
        if not isinstance(value, dict):
            return value
        normalized = dict(value)
        if "ruleId" not in normalized and "rule_id" in normalized:
            normalized["ruleId"] = normalized["rule_id"]
        if "ruleIndex" not in normalized and "rule_index" in normalized:
            normalized["ruleIndex"] = normalized["rule_index"]
        if "locations" in normalized and isinstance(normalized["locations"], dict):
            normalized["locations"] = [normalized["locations"]]
        level = normalized.get("level")
        if isinstance(level, str):
            normalized["level"] = _normalize_level(level)
        return normalized

    @field_validator("level", mode="before")
    @classmethod
    def normalize_level(cls, value: object) -> str:
        if not isinstance(value, str):
            return "warning"
        return _normalize_level(value)


class SarifRun(BaseModel):
    """One SARIF run; individual results remain separately parseable."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    tool: SarifTool = Field(default_factory=SarifTool)
    results: tuple[object, ...] = ()


class SarifDocument(BaseModel):
    """SARIF 2.1.0 document with extension fields retained."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    version: Literal["2.1.0"]
    schema_url: str | None = Field(default=None, alias="$schema")
    runs: tuple[SarifRun, ...] = Field(min_length=1)

    @model_validator(mode="before")
    @classmethod
    def infer_version_from_known_schema(cls, value: object) -> object:
        if isinstance(value, dict) and "version" not in value:
            schema_url = value.get("$schema")
            if isinstance(schema_url, str) and "sarif-2.1.0" in schema_url:
                return {**value, "version": "2.1.0"}
        return value


def parse_sarif(value: object) -> SarifDocument:
    """Parse SARIF JSON while tolerating documented tool shape variations."""
    if isinstance(value, bytes):
        try:
            value = json.loads(value)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise SarifError("SARIF bytes are not valid UTF-8 JSON") from error
    elif isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as error:
            raise SarifError("SARIF text is not valid JSON") from error
    try:
        document = SarifDocument.model_validate(value)
    except ValidationError as error:
        raise SarifError(f"invalid SARIF 2.1.0 document: {error}") from error
    return document


def result_rule_id(result: SarifResult, tool: SarifTool) -> str | None:
    """Resolve either ruleId or the tool driver's indexed rule table."""
    if result.rule_id is not None:
        return result.rule_id
    if result.rule_index is not None and result.rule_index < len(tool.driver.rules):
        return tool.driver.rules[result.rule_index].rule_id
    return None


def _normalize_level(value: str) -> str:
    normalized = value.strip().lower()
    if normalized in {"error", "fatal", "critical"}:
        return "error"
    if normalized in {"warning", "warn"}:
        return "warning"
    if normalized in {"note", "info", "informational"}:
        return "note"
    if normalized == "none":
        return "none"
    return "warning"
