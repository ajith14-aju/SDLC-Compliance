"""Command-line catalog inspection and linting. @req REQ-002"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from app.catalog.control_models import Control
from app.catalog.loader import CatalogContents, CatalogError, validate_catalog


def main(argv: Sequence[str] | None = None) -> int:
    """Run `sdlc-catalog validate | list | explain CONTROL_ID`."""
    parser = argparse.ArgumentParser(prog="sdlc-catalog")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="validate all promoted and draft controls")
    validate.add_argument("--catalog-root", type=Path)
    list_controls = commands.add_parser("list", help="list promoted and draft controls")
    list_controls.add_argument("--catalog-root", type=Path)
    explain = commands.add_parser("explain", help="show a control and its review state")
    explain.add_argument("control_id")
    explain.add_argument("--catalog-root", type=Path)
    args = parser.parse_args(argv)
    root = args.catalog_root or _default_catalog_root()

    try:
        catalog = validate_catalog(root)
    except (CatalogError, OSError) as error:
        print(f"sdlc-catalog: validation failed: {error}", file=sys.stderr)
        return 1

    if args.command == "validate":
        print(
            f"Catalog {catalog.catalog_version} valid: {len(catalog.promoted)} promoted, "
            f"{len(catalog.drafts)} draft controls"
        )
        return 0
    if args.command == "list":
        _render_list(catalog)
        return 0
    if args.command == "explain":
        control, state = _find_control(catalog, args.control_id)
        if control is None:
            print(f"sdlc-catalog: control not found: {args.control_id}", file=sys.stderr)
            return 1
        _render_control(control, state)
        return 0
    parser.error("unsupported command")
    return 2


def _default_catalog_root() -> Path:
    for directory in (Path.cwd(), *Path.cwd().parents):
        candidate = directory / "catalog" / "CATALOG_VERSION"
        if candidate.is_file():
            return candidate.parent
    return Path.cwd() / "catalog"


def _render_list(catalog: CatalogContents) -> None:
    for state, controls in (("PROMOTED", catalog.promoted), ("DRAFT", catalog.drafts)):
        for control in controls:
            print(f"{state}\t{control.control_id}\t{control.framework}\t{control.title}")


def _find_control(
    catalog: CatalogContents,
    control_id: str,
) -> tuple[Control | None, str | None]:
    for state, controls in (("PROMOTED", catalog.promoted), ("DRAFT", catalog.drafts)):
        for control in controls:
            if control.control_id == control_id:
                return control, state
    return None, None


def _render_control(control: Control, state: str | None) -> None:
    print(f"{control.control_id} [{state}] - {control.title}")
    print(f"Framework: {control.framework} {control.framework_version}")
    print(f"Source: {control.source_ref} ({control.source_url})")
    print(f"Stage: {control.sdlc_stage}; owner council: {control.owner_council}")
    print(f"Check: {control.check_type}; evidence: {control.evidence_source}")
    print(f"Severity: {control.severity}; enforcement: {control.enforcement}")
    print(f"Paraphrase: {control.paraphrase}")
    print(f"Remediation: {control.remediation_hint}")
    print(f"AI generated: {control.ai_generated}; verified by: {control.verified_by}")
    print(f"Verified on: {control.verified_on}")


if __name__ == "__main__":
    raise SystemExit(main())
