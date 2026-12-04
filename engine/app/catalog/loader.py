"""Load, validate, and lint versioned control catalogs. @req REQ-002"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

import jsonschema
import yaml
from pydantic import ValidationError

from app.catalog.control_models import Control


class CatalogError(ValueError):
    """Raised when a catalog file or control violates the catalog contract."""


@dataclass(frozen=True, slots=True)
class CatalogContents:
    """Validated promoted and unverified draft controls."""

    catalog_version: str
    promoted: tuple[Control, ...]
    drafts: tuple[Control, ...]


def load_secret_control(path: Path) -> Control:
    """Load the isolated legacy demo control."""
    return load_secret_control_text(path.read_text(encoding="utf-8"))


def load_secret_control_text(source: str) -> Control:
    """Parse the secret-gate control from the trusted demo baseline."""
    document = yaml.safe_load(source)
    if not isinstance(document, dict):
        raise CatalogError("legacy demo control must contain an object")
    try:
        return Control.model_validate(document)
    except ValidationError as error:
        raise CatalogError(f"invalid legacy demo control: {error}") from error


def load_catalog(catalog_root: Path) -> CatalogContents:
    """Validate all controls and return promoted and draft controls."""
    root = catalog_root.resolve()
    try:
        catalog_version = (root / "CATALOG_VERSION").read_text(encoding="utf-8").strip()
    except OSError as error:
        raise CatalogError(f"cannot load catalog version from {root}: {error}") from error
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", catalog_version):
        raise CatalogError(f"invalid catalog version: {catalog_version!r}")
    schema_path = root / "schema" / "control.schema.json"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CatalogError(f"cannot load control schema {schema_path}: {error}") from error

    if not isinstance(schema, dict):
        raise CatalogError(f"control schema must be a JSON object: {schema_path}")
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as error:
        raise CatalogError(f"invalid control schema {schema_path}: {error}") from error
    validator = jsonschema.Draft202012Validator(
        schema,
        format_checker=jsonschema.FormatChecker(),
    )

    promoted = _read_controls(root / "controls", validator, "promoted")
    drafts = _read_controls(root / "draft", validator, "draft")

    ids: set[str] = set()
    for control in (*promoted, *drafts):
        if control.control_id in ids:
            raise CatalogError(f"duplicate control_id: {control.control_id}")
        ids.add(control.control_id)
        _validate_framework_version(root, control)

    return CatalogContents(
        catalog_version=catalog_version,
        promoted=tuple(promoted),
        drafts=tuple(drafts),
    )


def validate_catalog(catalog_root: Path) -> CatalogContents:
    """Validate schema, framework pins, promotion state, and uniqueness."""
    return load_catalog(catalog_root)


def _read_controls(
    directory: Path,
    validator: jsonschema.Draft202012Validator,
    state: str,
) -> list[Control]:
    controls: list[Control] = []
    if not directory.exists():
        return controls
    for path in sorted(directory.glob("*.yaml")):
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as error:
            raise CatalogError(f"cannot parse {path}: {error}") from error
        documents = loaded if isinstance(loaded, list) else [loaded]
        if not documents:
            raise CatalogError(f"{path} contains no controls")
        for index, document in enumerate(documents, start=1):
            location = f"{path}:{index}"
            if not isinstance(document, dict):
                raise CatalogError(f"{location}: control must be a YAML object")
            try:
                validator.validate(document)
                control = Control.model_validate(document)
            except (jsonschema.ValidationError, ValidationError, TypeError) as error:
                raise CatalogError(f"{location}: invalid control: {error}") from error
            _validate_review_state(control, state, location)
            controls.append(control)
    return controls


def _validate_review_state(control: Control, state: str, location: str) -> None:
    if state == "promoted":
        if control.verified_by is None or not control.verified_by.strip():
            raise CatalogError(f"{location}: promoted control requires a named verified_by")
        if control.verified_on is None:
            raise CatalogError(f"{location}: promoted control requires verified_on")
        return
    if not control.ai_generated:
        raise CatalogError(f"{location}: draft controls must be marked ai_generated: true")
    if control.verified_by is not None or control.verified_on is not None:
        raise CatalogError(f"{location}: unpromoted drafts must have null verification fields")


def _validate_framework_version(catalog_root: Path, control: Control) -> None:
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", control.framework):
        raise CatalogError(f"{control.control_id}: invalid framework slug")
    version_path = catalog_root / "frameworks" / control.framework / "VERSION"
    try:
        pinned_version = version_path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise CatalogError(
            f"{control.control_id}: missing framework version pin {version_path}"
        ) from error
    if control.framework_version != pinned_version:
        raise CatalogError(
            f"{control.control_id}: framework_version {control.framework_version!r} "
            f"does not match {pinned_version!r} in {version_path}"
        )
