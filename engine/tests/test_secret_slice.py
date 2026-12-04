"""End-to-end deterministic secret gate tests. @req REQ-004"""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from app.catalog.control_models import Control
from app.catalog.loader import load_secret_control
from app.cli import ledger_main, render_text
from app.ledger.hashchain import JsonlLedger, LedgerVerificationError
from app.ledger.signing import LocalDevSigner
from app.orchestrator.secret_check import CheckResult, run_secret_check
from app.policy.base import Decision, Policy
from app.policy.rego_policy import RegoPolicy
from app.runtime.store import FileStore
from app.scanners.gitleaks import GitleaksScanner
from app.scanners.normalize import Finding, RunMode, SarifError, normalize_sarif

FIXTURES = Path(__file__).parent / "fixtures"
CONTROL = load_secret_control(
    Path(__file__).resolve().parents[1] / "app" / "resources" / "legacy_secret_control.yaml"
)


class FixtureScanner:
    """Return a checked-in golden SARIF fixture."""

    def __init__(self, fixture: str) -> None:
        self._fixture = fixture

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        del repository, base, head
        parsed: object = json.loads((FIXTURES / self._fixture).read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("fixture SARIF root must be an object")
        return parsed


class FixedClock:
    """Deterministic clock for repeatable test records."""

    def now(self) -> datetime:
        return datetime(2026, 12, 2, tzinfo=UTC)


def build_run(
    tmp_path: Path,
    fixture: str,
    mode: RunMode = "ci",
    policy: Policy | None = None,
) -> tuple[CheckResult, JsonlLedger]:
    """Run one golden SARIF fixture through the real policy and ledger."""
    state = tmp_path / ".sdlc"
    ledger = JsonlLedger(
        state / "ledger.jsonl",
        LocalDevSigner(state / "local-dev-ed25519.json"),
    )
    result = run_secret_check(
        repository=tmp_path,
        base="base-sha",
        head="head-sha",
        control=CONTROL,
        scanner=FixtureScanner(fixture),
        policy=policy or RegoPolicy(),
        ledger=ledger,
        store=FileStore(state / "runs"),
        clock=FixedClock(),
        mode=mode,
    )
    return result, ledger


def test_secret_finding_blocks_and_is_recorded_with_decision(tmp_path: Path) -> None:
    result, ledger = build_run(tmp_path, "gitleaks-secret.sarif")

    assert result.decision == "block"
    assert result.exit_code == 1
    assert result.authority == "authoritative"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert (
        finding.control_id,
        finding.stage,
        finding.severity,
        finding.file,
        finding.line,
        finding.tool,
        finding.mode,
        finding.authority,
    ) == (
        "CTRL-SEC-001",
        "security",
        "high",
        "src/example.py",
        12,
        "gitleaks",
        "ci",
        "authoritative",
    )
    assert finding.fingerprint.startswith("sha256:")
    serialized_findings = result.to_dict()["findings"]
    assert isinstance(serialized_findings, list)
    assert isinstance(serialized_findings[0], dict)
    assert serialized_findings[0]["decision"] == "block"
    assert "Potential secret" not in render_text(result)
    assert "CTRL-SEC-001 src/example.py:12" in render_text(result)
    assert ledger.verify() == 2
    entries = [
        json.loads(line) for line in (tmp_path / ".sdlc" / "ledger.jsonl").read_text().splitlines()
    ]
    assert [entry["payload"]["event_type"] for entry in entries] == ["finding", "decision"]
    assert entries[-1]["payload"]["data"]["decision"] == "block"
    assert "Potential secret" not in json.dumps(entries)
    evidence_path = (
        tmp_path
        / ".sdlc"
        / "evidence"
        / f"{result.findings[0].evidence_ref.removeprefix('sha256:')}.json"
    )
    assert evidence_path.is_file()
    evidence_digest = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
    assert finding.evidence_ref == f"sha256:{evidence_digest}"
    assert "Potential secret" not in evidence_path.read_text(encoding="utf-8")


def test_clean_diff_passes_and_records_authority(tmp_path: Path) -> None:
    result, ledger = build_run(tmp_path, "gitleaks-clean.sarif", mode="ci")

    assert result.decision == "pass"
    assert result.exit_code == 0
    assert result.authority_label == "AUTHORITATIVE - CI GATE"
    assert ledger.verify() == 1


def test_secret_pr_fails_then_fix_commit_passes_with_recorded_fixtures(
    tmp_path: Path,
) -> None:
    class FixturePolicy:
        def decide(self, finding: Finding, control: Control) -> Decision:
            del control
            return "block" if finding.category == "secret" else "info"

    fixture_policy = FixturePolicy()
    secret_result, _ = build_run(
        tmp_path / "secret-pr",
        "gitleaks-secret.sarif",
        policy=fixture_policy,
    )
    fixed_result, _ = build_run(
        tmp_path / "fix-commit",
        "gitleaks-clean.sarif",
        policy=fixture_policy,
    )

    assert secret_result.decision == "block"
    assert secret_result.exit_code == 1
    assert secret_result.findings[0].control_id == "CTRL-SEC-001"
    assert fixed_result.decision == "pass"
    assert fixed_result.exit_code == 0


def test_local_result_is_advisory(tmp_path: Path) -> None:
    result, _ = build_run(tmp_path, "gitleaks-secret.sarif", mode="local")

    assert result.authority == "advisory"
    assert result.authority_label == "ADVISORY - NOT THE GATE"
    assert "ADVISORY - NOT THE GATE" in render_text(result)


def test_cli_labels_local_and_ci_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI output reflects advisory local versus authoritative CI execution."""
    import app.cli as cli

    repository = tmp_path / "worktree"
    repository.mkdir()
    runtime_state = tmp_path / "runtime-state"
    runtime_temp = tmp_path / "runtime-temp"
    monkeypatch.setattr(cli, "_git_root", lambda _: repository)
    monkeypatch.setattr(cli, "_resolve_commit", lambda *_: "test-commit")
    monkeypatch.setattr(cli, "_load_control_from_base", lambda *_: CONTROL)
    monkeypatch.setattr(
        cli,
        "GitleaksScanner",
        lambda **_: FixtureScanner("gitleaks-clean.sarif"),
    )

    monkeypatch.setenv("SDLC_STATE_DIR", str(runtime_state))
    monkeypatch.setenv("SDLC_TEMP_DIR", str(runtime_temp))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert cli.main(["check", "--base", "origin/main", "--head", "HEAD"]) == 0
    assert "ADVISORY - NOT THE GATE" in capsys.readouterr().out

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cli.main(["check", "--base", "origin/main", "--head", "HEAD"]) == 0
    assert "AUTHORITATIVE - CI GATE" in capsys.readouterr().out
    assert (runtime_state / "ledger.jsonl").is_file()
    assert not (repository / ".sdlc").exists()


def test_result_without_line_is_dropped(tmp_path: Path) -> None:
    sarif = json.loads((FIXTURES / "gitleaks-missing-line.sarif").read_text())

    assert normalize_sarif(sarif, CONTROL, "ci", "authoritative") == []


def test_gitleaks_adapter_requests_sarif_for_exact_commit_range(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The production adapter supplies the verified base/head range to gitleaks."""
    import app.scanners.gitleaks as gitleaks

    calls: list[list[str]] = []

    def fake_run(
        command: list[str],
        cwd: Path,
        check: bool,
        capture_output: bool,
        text: bool,
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        del cwd, check, capture_output, text, timeout
        calls.append(command)
        report_path = Path(command[command.index("--report-path") + 1])
        report_path.write_text(
            (FIXTURES / "gitleaks-secret.sarif").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    scanner_temp = tmp_path / "scanner-temp"
    report = GitleaksScanner(executable="fake-gitleaks", temp_root=scanner_temp).scan(
        tmp_path, "base-commit", "head-commit"
    )
    assert scanner_temp.exists()

    assert report["version"] == "2.1.0"
    assert calls[0][0:2] == ["fake-gitleaks", "git"]
    assert calls[0][calls[0].index("--log-opts") + 1] == "base-commit..head-commit"
    assert calls[0][calls[0].index("--report-format") + 1] == "sarif"
    assert "--ignore-gitleaks-allow" in calls[0]
    trusted_config = (
        Path(gitleaks.__file__).resolve().parents[1] / "resources" / "gitleaks-default.toml"
    )
    assert str(trusted_config) in calls[0]


def test_gitleaks_adapter_scans_tree_when_base_equals_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.scanners.gitleaks as gitleaks

    calls: list[list[str]] = []

    def fake_run(
        command: list[str],
        cwd: Path,
        check: bool,
        capture_output: bool,
        text: bool,
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        del cwd, check, capture_output, text, timeout
        calls.append(command)
        report_path = Path(command[command.index("--report-path") + 1])
        report_path.write_text(
            (FIXTURES / "gitleaks-secret.sarif").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    scanner = GitleaksScanner(
        executable="fake-gitleaks",
        temp_root=tmp_path / "scanner-temp",
    )

    report = scanner.scan(tmp_path, "same-commit", "same-commit")

    assert report["version"] == "2.1.0"
    assert calls[0][0:2] == ["fake-gitleaks", "dir"]
    assert calls[0][-1] == str(tmp_path)
    assert (
        str(Path(gitleaks.__file__).resolve().parents[1] / "resources" / "gitleaks-default.toml")
        in calls[0]
    )


def test_gitleaks_adapter_scans_one_file_in_working_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.scanners.gitleaks as gitleaks

    calls: list[list[str]] = []
    file_path = tmp_path / "src" / "example.py"
    file_path.parent.mkdir()
    file_path.write_text('password = "fake-canary"', encoding="utf-8")

    def fake_run(
        command: list[str],
        cwd: Path,
        check: bool,
        capture_output: bool,
        text: bool,
        timeout: int,
    ) -> subprocess.CompletedProcess[str]:
        del cwd, check, capture_output, text, timeout
        calls.append(command)
        report_path = Path(command[command.index("--report-path") + 1])
        report_path.write_text(
            (FIXTURES / "gitleaks-secret.sarif").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    scanner_temp = tmp_path / "scanner-temp"
    report = GitleaksScanner(executable="fake-gitleaks", temp_root=scanner_temp).scan_file(
        tmp_path, file_path
    )

    assert report["version"] == "2.1.0"
    assert calls[0][0:2] == ["fake-gitleaks", "dir"]
    assert calls[0][-1] == str(file_path)
    assert (
        str(Path(gitleaks.__file__).resolve().parents[1] / "resources" / "gitleaks-default.toml")
        in calls[0]
    )


def test_cli_file_scan_returns_per_finding_policy_decision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import app.cli as cli

    repository = tmp_path / "repository"
    file_path = repository / "src" / "example.py"
    file_path.parent.mkdir(parents=True)
    file_path.write_text('password = "fake-canary"', encoding="utf-8")
    report: object = json.loads((FIXTURES / "gitleaks-secret.sarif").read_text(encoding="utf-8"))

    class FileScanner:
        def scan_file(self, scanned_repository: Path, scanned_file: Path) -> dict[str, object]:
            assert scanned_repository == repository
            assert scanned_file == file_path
            assert isinstance(report, dict)
            return report

    monkeypatch.setattr(cli, "_git_root", lambda _: repository)
    monkeypatch.setattr(cli, "_resolve_commit", lambda *_: "test-commit")
    monkeypatch.setattr(cli, "_load_control_from_base", lambda *_: CONTROL)
    monkeypatch.setattr(cli, "GitleaksScanner", lambda **_: FileScanner())
    monkeypatch.setenv("GITHUB_ACTIONS", "false")
    monkeypatch.setenv("SDLC_STATE_DIR", str(tmp_path / "state"))

    exit_code = cli.main(
        [
            "check",
            "--base",
            "HEAD",
            "--head",
            "HEAD",
            "--file",
            str(file_path),
            "--json",
        ]
    )
    output = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert output["authority_label"] == "ADVISORY - NOT THE GATE"
    assert output["findings"][0]["decision"] == "block"


def test_cli_rejects_file_outside_repository(tmp_path: Path) -> None:
    import app.cli as cli

    repository = tmp_path / "repository"
    repository.mkdir()
    outside_file = tmp_path / "outside.py"
    outside_file.write_text("pass", encoding="utf-8")

    with pytest.raises(ValueError, match="inside the Git workspace"):
        cli._resolve_workspace_file(repository, outside_file)


def test_invalid_sarif_is_rejected_not_treated_as_clean() -> None:
    with pytest.raises(SarifError):
        normalize_sarif({}, CONTROL, "ci", "authoritative")


def test_tampered_ledger_fails_verification(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, ledger = build_run(tmp_path, "gitleaks-secret.sarif")
    ledger_path = tmp_path / ".sdlc" / "ledger.jsonl"
    public_key = tmp_path / ".sdlc" / "local-dev-ed25519.pub"
    assert (
        ledger_main(["verify", "--ledger", str(ledger_path), "--public-key", str(public_key)]) == 0
    )
    assert "verified 2 ledger entries" in capsys.readouterr().out

    original = ledger_path.read_bytes()
    ledger_path.write_bytes(original.replace(b'"warning"', b'"Warning"', 1))

    with pytest.raises(LedgerVerificationError):
        ledger.verify()
    assert (
        ledger_main(["verify", "--ledger", str(ledger_path), "--public-key", str(public_key)]) == 1
    )
    assert "verification failed" in capsys.readouterr().err
