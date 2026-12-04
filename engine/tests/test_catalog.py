"""Catalog, policy adapter, and exception validation tests. @req REQ-002"""

from __future__ import annotations

import shutil
from datetime import date
from pathlib import Path

import pytest
import yaml
from app.catalog.cli import main as catalog_main
from app.catalog.control_models import Control
from app.catalog.loader import CatalogError, load_catalog, validate_catalog
from app.policy.models import ExceptionRecord, PolicyContext
from app.policy.rego_policy import RegoPolicy
from app.scanners.normalize import Finding
from pydantic import ValidationError

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CATALOG_ROOT = REPOSITORY_ROOT / "catalog"


def test_starter_catalogs_validate_as_unverified_drafts() -> None:
    catalog = validate_catalog(CATALOG_ROOT)

    assert catalog.catalog_version == "0.1.0"
    assert len(catalog.promoted) == 0
    assert len(catalog.drafts) == 60
    assert all(control.ai_generated for control in catalog.drafts)
    assert all(control.verified_by is None for control in catalog.drafts)
    assert all(control.verified_on is None for control in catalog.drafts)
    categories = {
        control.control_id: control.params["finding_category"] for control in catalog.drafts
    }
    assert categories["CTRL-SSDF-004"] == "sca"
    assert categories["CTRL-CUSTOM-004"] == "sca"


def test_catalog_cli_validates_lists_and_explains_drafts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    root = str(CATALOG_ROOT)

    assert catalog_main(["validate", "--catalog-root", root]) == 0
    assert "0 promoted, 60 draft controls" in capsys.readouterr().out

    assert catalog_main(["list", "--catalog-root", root]) == 0
    listing = capsys.readouterr().out
    assert listing.count("DRAFT\t") == 60
    assert "CTRL-ASVS-001" in listing

    assert catalog_main(["explain", "CTRL-ASVS-001", "--catalog-root", root]) == 0
    explanation = capsys.readouterr().out
    assert "CTRL-ASVS-001 [DRAFT]" in explanation
    assert "verified by: None" in explanation


def test_unverified_control_cannot_be_promoted(tmp_path: Path) -> None:
    catalog_root = _copy_minimal_catalog(tmp_path)
    control = load_catalog(CATALOG_ROOT).drafts[0].model_dump(mode="json")
    (catalog_root / "controls" / "unverified.yaml").write_text(
        yaml.safe_dump(control),
        encoding="utf-8",
    )

    with pytest.raises(CatalogError, match="requires a named verified_by"):
        validate_catalog(catalog_root)


def test_framework_version_must_match_pin(tmp_path: Path) -> None:
    catalog_root = _copy_minimal_catalog(tmp_path)
    control = load_catalog(CATALOG_ROOT).drafts[0].model_dump(mode="json")
    control["framework_version"] = "4.0.0"
    (catalog_root / "draft" / "version-drift.yaml").write_text(
        yaml.safe_dump(control),
        encoding="utf-8",
    )

    with pytest.raises(CatalogError, match="does not match"):
        validate_catalog(catalog_root)


def test_control_requires_an_explicit_policy_category() -> None:
    control_data = load_catalog(CATALOG_ROOT).drafts[0].model_dump(mode="json")
    control_data["params"].pop("finding_category")

    with pytest.raises(ValidationError, match="params.finding_category"):
        Control.model_validate(control_data)


def test_catalog_lint_rejects_an_invalid_json_schema(tmp_path: Path) -> None:
    catalog_root = _copy_minimal_catalog(tmp_path)
    (catalog_root / "schema" / "control.schema.json").write_text(
        '{"type": "not-a-json-schema-type"}',
        encoding="utf-8",
    )

    with pytest.raises(CatalogError, match="invalid control schema"):
        validate_catalog(catalog_root)


def test_rego_adapter_evaluates_exception_from_verified_context() -> None:
    control = load_catalog(CATALOG_ROOT).drafts[0]
    finding = Finding(
        control_id=control.control_id,
        category="sca",
        stage="release",
        severity="medium",
        file="requirements.txt",
        line=1,
        evidence_ref="sha256:" + "a" * 64,
        tool="test",
        fingerprint="sha256:" + "b" * 64,
        mode="ci",
        authority="authoritative",
    )
    context = PolicyContext(
        evaluation_date=date(2026, 12, 1),
        author_id="principal-author",
        exception=ExceptionRecord(
            reason="Remediation is scheduled",
            expiry=date(2026, 12, 31),
            requested_by="principal-author",
            approver_id="principal-approver",
        ),
    )

    outcome = RegoPolicy().evaluate(finding, control, context)

    assert outcome["decision"] == "warn"
    assert "valid exception" in outcome["reason"].lower()


def test_exception_identity_fields_reject_email_addresses() -> None:
    with pytest.raises(ValidationError, match="verified principal IDs"):
        ExceptionRecord(
            reason="Use a verified subject",
            expiry=date(2026, 12, 31),
            requested_by="author@example.test",
            approver_id="principal-approver",
        )


def _copy_minimal_catalog(tmp_path: Path) -> Path:
    source = CATALOG_ROOT
    destination = tmp_path / "catalog"
    (destination / "schema").mkdir(parents=True)
    (destination / "frameworks" / "owasp-asvs").mkdir(parents=True)
    (destination / "controls").mkdir()
    (destination / "draft").mkdir()
    shutil.copyfile(
        source / "schema" / "control.schema.json",
        destination / "schema" / "control.schema.json",
    )
    (destination / "CATALOG_VERSION").write_text("0.1.0", encoding="utf-8")
    (destination / "frameworks" / "owasp-asvs" / "VERSION").write_text("5.0.0", encoding="utf-8")
    return destination
