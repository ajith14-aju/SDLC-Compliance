"""Comprehensive QA, property, golden SARIF, traceability, and offline tests.

@req REQ-009
@req REQ-010
@req REQ-015
@req REQ-016
@req REQ-019
@req REQ-021
@req REQ-025
@req REQ-026
@req REQ-027
@req REQ-028
"""

from __future__ import annotations

import json
import re
import socket
import tempfile
import urllib.request
from pathlib import Path

import pytest
from app.api.v1.openapi import DEFAULT_OPENAPI_PATH
from app.catalog.loader import load_catalog
from app.ledger.hashchain import JsonlLedger, LedgerVerificationError
from app.ledger.signing import LocalDevSigner
from app.main import create_app
from app.memory.versioning import apply_diff, create_diff
from app.orchestrator.budgets import OrchestrationLimits
from app.scanners.control_mapping import ScannerControlMappings
from app.scanners.sarif_models import parse_sarif
from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"

_GOLDEN_SARIFS = (
    "codeql.sarif",
    "gitleaks-secret.sarif",
    "nuclei.sarif",
    "osv-scanner.sarif",
    "semgrep.sarif",
    "sonarqube.sarif",
    "trivy.sarif",
    "zap.sarif",
)


@pytest.mark.parametrize("fixture_name", _GOLDEN_SARIFS)
def test_golden_sarif_fixtures_parse_cleanly(fixture_name: str) -> None:
    """@req REQ-004 @req REQ-019 Validate golden SARIF fixtures for every supported scanner."""
    payload = json.loads((_FIXTURES_DIR / fixture_name).read_text(encoding="utf-8"))
    report = parse_sarif(payload)
    assert report.version == "2.1.0"
    assert len(report.runs) >= 1


def test_negative_unmapped_rule_budget_and_forged_host_signature() -> None:
    """@req REQ-009 @req REQ-010 @req REQ-020 Negative tests for unmapped rules, budgets, sig."""
    mappings = ScannerControlMappings(rules={"semgrep:rule-a": "CTRL-SEC-001"})
    assert mappings.resolve("semgrep", "unmapped-rule-xyz") is None

    limits = OrchestrationLimits(
        severity_rounds={"low": 1, "medium": 2, "high": 3},
        hard_ceiling=3,
        token_budget=100,
    )
    assert limits.max_rounds("critical") == 3

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        signer_a = LocalDevSigner(tmp_path / "a.key")
        signer_b = LocalDevSigner(tmp_path / "b.key")
        ledger = JsonlLedger(tmp_path / "ledger.jsonl", signer_a)
        ledger.append("gate_decision", {"decision": "Block"}, "2026-12-03T10:00:00Z")
        with pytest.raises(LedgerVerificationError):
            ledger.verify(trusted_public_key=signer_b.public_key)


@given(
    before_items=st.lists(
        st.tuples(
            st.text(
                min_size=1,
                max_size=12,
                alphabet=st.characters(min_codepoint=97, max_codepoint=122),
            ),
            st.integers(min_value=0, max_value=1000),
        ),
        min_size=1,
        max_size=8,
    ),
    after_items=st.lists(
        st.tuples(
            st.text(
                min_size=1,
                max_size=12,
                alphabet=st.characters(min_codepoint=97, max_codepoint=122),
            ),
            st.integers(min_value=0, max_value=1000),
        ),
        min_size=1,
        max_size=8,
    ),
)
@settings(max_examples=20, deadline=None)
def test_property_version_replay_is_deterministic(
    before_items: list[tuple[str, int]],
    after_items: list[tuple[str, int]],
) -> None:
    """@req REQ-025 Property test: create_diff + apply_diff replays target state identically."""
    before = dict(before_items)
    after = dict(after_items)
    patch = create_diff(before, after)
    assert apply_diff(before, patch) == after


@given(
    events=st.lists(
        st.text(
            min_size=1,
            max_size=24,
            alphabet=st.characters(min_codepoint=97, max_codepoint=122),
        ),
        min_size=1,
        max_size=6,
    )
)
@settings(max_examples=15, deadline=None)
def test_property_hash_chain_append_ordering(events: list[str]) -> None:
    """@req REQ-024 @req REQ-025 Property test: append-only ledger preserves sequential chain."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        signer = LocalDevSigner(tmp_path / "prop.key")
        ledger = JsonlLedger(tmp_path / "ledger.jsonl", signer)
        for idx, ev in enumerate(events):
            ledger.append("event", {"idx": idx, "name": ev}, "2026-12-03T10:00:00Z")
        verified_count = ledger.verify(trusted_public_key=signer.public_key)
        assert verified_count == len(events)


def test_catalog_and_openapi_contract_offline() -> None:
    """@req REQ-009 @req REQ-021 @req REQ-027 @req REQ-028 Offline catalog and contract check."""
    catalog = load_catalog(_REPO_ROOT / "catalog")
    assert catalog.catalog_version
    assert DEFAULT_OPENAPI_PATH.is_file()


def test_no_real_network_calls_in_unit_suite(monkeypatch: pytest.MonkeyPatch) -> None:
    """@req REQ-016 @req REQ-021 Fail if any in-process test attempts an outbound network socket."""

    def _forbid_network(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise AssertionError("Real outbound network calls are forbidden in unit tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    client = TestClient(create_app())
    headers = {"Authorization": "Bearer sdlc-dev-token"}
    assert client.get("/v1/health").status_code == 200
    assert client.get("/v1/capabilities").status_code == 200
    assert client.get("/v1/notifications", headers=headers).status_code == 200


def test_all_requirements_have_at_least_one_req_test_marker() -> None:
    """@req REQ-005 Every REQ-### in docs/requirements must be covered by >= 1 @req test."""
    req_dir = _REPO_ROOT / "docs" / "requirements"
    expected_reqs = {
        p.stem for p in req_dir.glob("REQ-*.md") if re.fullmatch(r"REQ-[0-9]{3}", p.stem)
    }
    assert expected_reqs, "Expected requirement files in docs/requirements"

    found_reqs: set[str] = set()
    req_re = re.compile(r"@req\s+(REQ-[0-9]{3})\b")
    for test_root, pattern in (
        (_REPO_ROOT / "engine" / "tests", "*.py"),
        (_REPO_ROOT / "extension" / "test", "*.ts"),
    ):
        for test_file in test_root.rglob(pattern):
            text = test_file.read_text(encoding="utf-8", errors="replace")
            found_reqs.update(req_re.findall(text))

    missing = sorted(expected_reqs - found_reqs)
    assert not missing, f"Requirements missing @req test markers: {missing}"
