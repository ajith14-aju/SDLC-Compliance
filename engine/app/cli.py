"""CLI entry points for the deterministic secret-check vertical slice. @req REQ-004"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from app.catalog.control_models import Control
from app.catalog.loader import load_secret_control_text
from app.cicd.governance import verify_required_branch_protection
from app.connectors.github import GitHubRestClient
from app.ledger.hashchain import JsonlLedger, LedgerVerificationError
from app.ledger.signing import LocalDevSigner, load_local_keyring, load_local_public_key
from app.orchestrator.scanner_gate import run_sarif_gate
from app.orchestrator.secret_check import CheckResult, run_secret_check
from app.policy.rego_policy import PolicyError, RegoPolicy
from app.runtime.clock import SystemClock
from app.runtime.store import FileStore
from app.scanners._adapter_utils import ScannerAdapterError
from app.scanners.base import Scanner
from app.scanners.gitleaks import GitleaksScanner, ScannerError
from app.scanners.ingest import ScannerReport
from app.scanners.normalize import RunMode
from app.scanners.osv_scanner import OsvScanner
from app.scanners.semgrep import SemgrepScanner
from app.scanners.trivy import TrivyScanner


class _SingleFileScanner:
    """Adapt the scanner's one-file operation to the shared run pipeline."""

    def __init__(self, scanner: GitleaksScanner, file_path: Path) -> None:
        self._scanner = scanner
        self._file_path = file_path

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        del base, head
        return self._scanner.scan_file(repository, self._file_path)


class _SarifFileScanner:
    """Adapt a previously generated SARIF file to the legacy secret gate."""

    def __init__(self, report_path: Path) -> None:
        self._report_path = report_path

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        del repository, base, head
        try:
            report = json.loads(self._report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ScannerError("provided scanner report is not valid JSON") from error
        if not isinstance(report, dict):
            raise ScannerError("provided scanner report root must be an object")
        return report


def main(argv: Sequence[str] | None = None) -> int:
    """Run scanner adapters, CI gates, or the legacy secret check."""
    parser = argparse.ArgumentParser(prog="sdlc")
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="scan a Git revision range for secrets")
    check.add_argument("--base", required=True)
    check.add_argument("--head", required=True)
    check.add_argument("--file", type=Path, help="scan one saved workspace file")
    check.add_argument("--sarif", type=Path, help="evaluate an existing SARIF report")
    check.add_argument("--json", action="store_true", dest="json_output")
    scan = commands.add_parser("scan", help="run a pinned scanner adapter and emit SARIF")
    scan.add_argument(
        "--tool", required=True, choices=("gitleaks", "semgrep", "trivy", "osv-scanner")
    )
    scan.add_argument("--base", default="HEAD")
    scan.add_argument("--head", default="HEAD")
    scan.add_argument("--config", type=Path, help="trusted Semgrep rules file")
    scan.add_argument("--image", help="optional container image reference for Trivy")
    scan.add_argument("--output", type=Path, required=True)
    gate = commands.add_parser("gate", help="evaluate SARIF reports using catalog controls")
    gate.add_argument("--sarif", type=Path, action="append", required=True)
    gate.add_argument("--catalog-root", type=Path, default=Path("catalog"))
    gate.add_argument("--mapping-file", type=Path)
    gate.add_argument(
        "--exposure",
        choices=("development", "staging", "production"),
        default="development",
    )
    protection = commands.add_parser(
        "verify-branch-protection",
        help="verify the required governance check and reviewers through GitHub",
    )
    protection.add_argument("--owner", required=True)
    protection.add_argument("--repository", required=True)
    protection.add_argument("--branch", required=True)
    protection.add_argument(
        "--required-check",
        default="SDLC Governance / sdlc-check",
    )
    protection.add_argument("--minimum-approvals", type=int, default=1)
    mcp_cmd = commands.add_parser(
        "mcp",
        help="run the read-only governance MCP server over stdio or streamable-http",
    )
    mcp_cmd.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
    )
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from app.api.mcp import run_mcp_server

        run_mcp_server(transport=args.transport)
        return 0
    if args.command == "scan":
        return _scan_main(args)
    if args.command == "gate":
        return _gate_main(args)
    if args.command == "verify-branch-protection":
        return _verify_branch_protection_main(args)
    if args.command != "check":
        parser.error("unsupported command")

    try:
        repository = _git_root(Path.cwd())
        base = _resolve_commit(repository, args.base)
        head = _resolve_commit(repository, args.head)
        file_path = _resolve_workspace_file(repository, args.file) if args.file else None
        state_dir = Path(os.environ.get("SDLC_STATE_DIR", repository / ".sdlc")).resolve()
        scanner_temp = Path(os.environ.get("SDLC_TEMP_DIR", state_dir / "tmp")).resolve()
        signer = LocalDevSigner(state_dir / "local-dev-ed25519.json")
        ledger = JsonlLedger(state_dir / "ledger.jsonl", signer)
        mode: RunMode = "ci" if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else "local"
        scanner = GitleaksScanner(temp_root=scanner_temp)
        scanner_for_run: Scanner
        if args.sarif is not None:
            if file_path is not None:
                raise ValueError("--sarif and --file cannot be used together")
            scanner_for_run = _SarifFileScanner(args.sarif)
        elif file_path is not None:
            scanner_for_run = _SingleFileScanner(scanner, file_path)
        else:
            scanner_for_run = scanner
        result = run_secret_check(
            repository=repository,
            base=base,
            head=head,
            control=_load_control_from_base(repository, base),
            scanner=scanner_for_run,
            policy=RegoPolicy(),
            ledger=ledger,
            store=FileStore(state_dir / "runs"),
            clock=SystemClock(),
            mode=mode,
        )
    except (
        OSError,
        ValueError,
        ScannerError,
        LedgerVerificationError,
        PolicyError,
        subprocess.SubprocessError,
    ) as error:
        print(f"sdlc: {error}", file=sys.stderr)
        return 2

    if args.json_output:
        print(json.dumps(result.to_dict(), sort_keys=True, indent=2))
    else:
        print(render_text(result))
    return result.exit_code


def _verify_branch_protection_main(args: argparse.Namespace) -> int:
    """Run the merge-protection check only in the GitHub Actions CI authority."""
    if os.environ.get("GITHUB_ACTIONS", "").lower() != "true":
        print(
            "sdlc verify-branch-protection: CI authority is required",
            file=sys.stderr,
        )
        return 2
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        print("sdlc verify-branch-protection: GitHub token is unavailable", file=sys.stderr)
        return 2
    try:
        source = GitHubRestClient(
            token,
            api_base_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        )
        report = verify_required_branch_protection(
            source=source,
            owner=args.owner,
            repository=args.repository,
            branch=args.branch,
            mode="ci",
            required_check=args.required_check,
            minimum_approvals=args.minimum_approvals,
        )
    except (OSError, ValueError) as error:
        print(f"sdlc verify-branch-protection: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report.model_dump(mode="json"), sort_keys=True, indent=2))
    return 0 if report.status == "pass" else 1


def _scan_main(args: argparse.Namespace) -> int:
    """Run one external scanner adapter and persist its raw SARIF report."""
    try:
        repository = _git_root(Path.cwd())
        state_dir = Path(os.environ.get("SDLC_STATE_DIR", repository / ".sdlc")).resolve()
        scanner_temp = Path(os.environ.get("SDLC_TEMP_DIR", state_dir / "tmp")).resolve()
        if args.tool == "gitleaks":
            scanner: Scanner = GitleaksScanner(temp_root=scanner_temp)
        elif args.tool == "semgrep":
            if args.config is None:
                raise ValueError("--config is required for Semgrep")
            scanner = SemgrepScanner(args.config, temp_root=scanner_temp)
        elif args.tool == "trivy":
            scanner = TrivyScanner(temp_root=scanner_temp, image=args.image)
        else:
            scanner = OsvScanner()
        report = scanner.scan(repository, args.base, args.head)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(report, sort_keys=True, indent=2),
            encoding="utf-8",
        )
    except (
        OSError,
        ValueError,
        ScannerError,
        ScannerAdapterError,
        subprocess.SubprocessError,
    ) as error:
        print(f"sdlc scan: {error}", file=sys.stderr)
        return 2
    print(f"SARIF report written to {args.output}")
    return 0


def _gate_main(args: argparse.Namespace) -> int:
    """Evaluate one or more local SARIF reports and record the engine decision."""
    try:
        repository = _git_root(Path.cwd())
        reports: list[ScannerReport] = []
        for report_path in args.sarif:
            value = json.loads(report_path.read_text(encoding="utf-8"))
            reports.append(ScannerReport(tool_name=report_path.stem, sarif=value))
        catalog_root = args.catalog_root.resolve()
        mapping_path = args.mapping_file or catalog_root / "scanner-mappings.yaml"
        state_dir = Path(os.environ.get("SDLC_STATE_DIR", repository / ".sdlc")).resolve()
        mode: RunMode = "ci" if os.environ.get("GITHUB_ACTIONS", "").lower() == "true" else "local"
        result = run_sarif_gate(
            tuple(reports),
            catalog_root=catalog_root,
            mapping_path=mapping_path.resolve(),
            policy=RegoPolicy(),
            ledger=JsonlLedger(
                state_dir / "ledger.jsonl",
                LocalDevSigner(state_dir / "local-dev-ed25519.json"),
            ),
            store=FileStore(state_dir / "runs"),
            clock=SystemClock(),
            mode=mode,
            exposure=args.exposure,
        )
    except (OSError, ValueError, PolicyError, subprocess.SubprocessError) as error:
        print(f"sdlc gate: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result.to_dict(), sort_keys=True, indent=2))
    return result.exit_code


def ledger_main(argv: Sequence[str] | None = None) -> int:
    """Run `sdlc-ledger verify`."""
    parser = argparse.ArgumentParser(prog="sdlc-ledger")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="verify the Tier 0 JSONL ledger")
    verify.add_argument("--ledger", type=Path, default=Path(".sdlc/ledger.jsonl"))
    verify.add_argument(
        "--public-key",
        type=Path,
        default=Path(".sdlc/local-dev-ed25519.pub"),
    )
    verify.add_argument("--keyring", type=Path)
    verify.add_argument("--from", type=int, default=1, dest="from_seq")
    verify.add_argument("--to", type=int)
    args = parser.parse_args(argv)
    try:
        keyring_path = args.keyring or args.public_key.with_suffix(".keyring.json")
        trusted_public_key: bytes | dict[str, bytes]
        if keyring_path.is_file():
            trusted_public_key = load_local_keyring(keyring_path)
        else:
            trusted_public_key = load_local_public_key(args.public_key)
        ledger = JsonlLedger(args.ledger)
        count = ledger.verify(
            trusted_public_key,
            from_seq=args.from_seq,
            to_seq=args.to,
        )
    except (OSError, ValueError, LedgerVerificationError) as error:
        print(f"sdlc-ledger: verification failed: {error}", file=sys.stderr)
        return 1
    if args.from_seq == 1 and args.to is None:
        print(f"NOT FOR PRODUCTION: verified {count} ledger entries")
    else:
        end = args.to if args.to is not None else args.from_seq + count - 1
        print(f"NOT FOR PRODUCTION: verified entries {args.from_seq}-{end}")
    return 0


def _git_root(start: Path) -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=start,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return Path(result.stdout.strip()).resolve()


def _resolve_commit(repository: Path, reference: str) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{reference}^{{commit}}"],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return result.stdout.strip()


def _resolve_workspace_file(repository: Path, file_path: Path) -> Path:
    resolved_repository = repository.resolve()
    resolved_file = (
        file_path if file_path.is_absolute() else resolved_repository / file_path
    ).resolve(strict=True)
    try:
        resolved_file.relative_to(resolved_repository)
    except ValueError as error:
        raise ValueError("the file to scan must be inside the Git workspace") from error
    if not resolved_file.is_file():
        raise ValueError("the file to scan must be a regular file")
    return resolved_file


def _load_control_from_base(repository: Path, base: str) -> Control:
    """Load policy from the protected base revision, never the untrusted PR head."""
    result = subprocess.run(
        ["git", "show", f"{base}:engine/app/resources/legacy_secret_control.yaml"],
        cwd=repository,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return load_secret_control_text(result.stdout)


def render_text(result: CheckResult) -> str:
    """Render a sanitized terminal summary; no SARIF messages or source snippets."""
    lines = [
        result.authority_label,
        f"Decision: {result.decision.upper()} (run {result.run_id})",
    ]
    lines.extend(
        (
            f"{finding.control_id} {finding.file}:{finding.line}"
            if finding.file is not None and finding.line is not None
            else f"{finding.control_id} evidence:{finding.evidence_ref}"
        )
        for finding in result.findings
    )
    return "\n".join(lines)
