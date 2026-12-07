"""Service layer backing the /v1 IDE API endpoints. @req REQ-014 @req REQ-017"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field

from app.api.v1.auth import (
    AuthenticatedSession,
    principal_permissions_for_roles,
    principal_summary_roles,
)
from app.api.v1.errors import ProblemException
from app.api.v1.models import (
    AddCustomRuleResponse,
    ApiAuthority,
    ApiRunMode,
    AuditBlackboardEntry,
    AuditEgressEvent,
    AuditStageRecord,
    CapabilitiesResponse,
    CouncilProgressEvent,
    CustomComplianceRuleInput,
    DiagnosticFinding,
    DiagnosticPosition,
    DiagnosticRange,
    EgressPolicyResponse,
    EgressPrepareRequest,
    EgressPrepareResponse,
    EvidenceBundleCreateRequest,
    EvidenceBundleCreateResponse,
    EvidenceBundleReportResponse,
    EvidenceBundleVerifyResponse,
    ExceptionApproveRequest,
    ExceptionCreateRequest,
    ExceptionItem,
    ExceptionListResponse,
    FileAnalysisRequest,
    FileAnalysisResponse,
    FindingFeedbackRequest,
    FindingFeedbackResponse,
    FindingsListResponse,
    GateControlStatus,
    GateDecisionState,
    GateStatusResponse,
    GoNoGoDecision,
    GoNoGoReportResponse,
    HealthResponse,
    NotificationAckResponse,
    NotificationItem,
    NotificationsListResponse,
    PageMeta,
    PrincipalProfileResponse,
    ProjectInitRequest,
    ProjectInitResponse,
    ProjectRequirementsValidateRequest,
    ProjectRequirementsValidateResponse,
    RequirementAnalyzeRequest,
    RequirementAnalyzeResponse,
    RequirementDetail,
    RequirementListResponse,
    RequirementSummary,
    RoleDefinition,
    RolesListResponse,
    TraceabilityChainResponse,
    TraceabilityNode,
    WorkspaceAnalysisJobResponse,
    WorkspaceAnalysisRequest,
)
from app.catalog.loader import load_catalog
from app.councils.config import CouncilRegistry
from app.councils.contracts import AgentPrompt
from app.councils.requirements.analysis import (
    BusinessGoal,
    RequirementAnalysisRequest,
    RequirementAnalyzer,
    RequirementInput,
)
from app.egress.classify import DataClassifier, DetectionSpan
from app.egress.gate import (
    EgressGate,
    EgressPolicy,
    EgressRequest,
    InMemoryEgressAuditSink,
)
from app.egress.redact import Redactor
from app.identity.principals import VerifiedPrincipal
from app.identity.roles import (
    ROLE_PERMISSIONS,
    AuthorizationError,
    require_permission,
    require_role,
)
from app.json_types import JsonValue, validate_json_value
from app.ledger.hashchain import LedgerSink
from app.ledger.signing import Signer
from app.llm.factory import ModelProfile, get_model_name
from app.llm.gateway import (
    EgressBlocked,
    LLMGateway,
    OutputValidationError,
    ProviderError,
)
from app.orchestrator.trust_feedback import (
    FeedbackKind as TrustFeedbackKind,
)
from app.orchestrator.trust_feedback import (
    FeedbackRecord,
    TrustFeedbackStore,
    UnknownTrustFinding,
)
from app.scanners.project_governance import (
    CustomRule,
    add_custom_rule,
    evaluate_custom_rules_on_text,
    init_project_governance,
    load_custom_rules,
    validate_project_requirements,
)
from app.scanners.workspace import collect_workspace_files

_LOGGER = logging.getLogger(__name__)
_REPO_ROOT = Path(__file__).resolve().parents[4]
_DEFAULT_CATALOG_ROOT = _REPO_ROOT / "catalog"
_DEFAULT_COUNCILS_PATH = Path(__file__).resolve().parents[2] / "resources" / "councils.yaml"
_DEFAULT_REQUIREMENTS_DIR = _REPO_ROOT / "docs" / "requirements"

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "CTRL-SEC-001",
        "aws-access-key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "CTRL-SEC-001",
        "private-key-header",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "CTRL-SEC-001",
        "hardcoded-credential",
        re.compile(
            r"""(?i)\b(?:password|passwd|secret|api_key|apikey|token)\s*[:=]\s*["'][^"']{6,}["']"""
        ),
    ),
)
_REQ_MARKER_RE = re.compile(r"@req\s+(REQ-[0-9]{3})\b")


class _NoOpDetector:
    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


def _sha256_prefixed(payload: JsonValue) -> str:
    canonical = rfc8785.dumps(payload)
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


class _EphemeralDevSigner:
    """NOT FOR PRODUCTION: in-memory Ed25519 signer when no key_path/Vault is injected."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self) -> None:
        self._private = Ed25519PrivateKey.generate()
        self._public_bytes = self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._key_id = "ephemeral-" + hashlib.sha256(self._public_bytes).hexdigest()[:12]

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key(self) -> bytes:
        return self._public_bytes

    def sign(self, payload: bytes) -> bytes:
        return self._private.sign(payload)

    def public_key_for(self, key_id: str) -> bytes | None:
        return self._public_bytes if key_id == self._key_id else None


class _InMemoryTrustFeedbackStore:
    """In-memory TrustFeedbackStore for default/local v1 API instances."""

    def __init__(self) -> None:
        self._registry: dict[tuple[str, str], str] = {}
        self._records: dict[tuple[str, str], FeedbackRecord] = {}

    def register_findings(
        self,
        workspace_id: str,
        findings: Sequence[tuple[str, str]],
    ) -> None:
        for finding_id, control_id in findings:
            self._registry[(workspace_id, finding_id)] = control_id

    def record_feedback(
        self,
        workspace_id: str,
        finding_id: str,
        feedback: TrustFeedbackKind,
        reason: str,
        principal_id: str,
    ) -> FeedbackRecord:
        control_id = self._registry.get((workspace_id, finding_id))
        if control_id is None:
            raise UnknownTrustFinding(f"Unknown finding {finding_id!r}")
        record = FeedbackRecord(
            feedback_id=f"fb-{uuid.uuid4().hex[:12]}",
            workspace_id=workspace_id,
            finding_id=finding_id,
            control_id=control_id,
            feedback=feedback,
            reason=reason,
            principal_id=principal_id,
            recorded_at=datetime.now(UTC),
        )
        self._records[(workspace_id, finding_id)] = record
        return record

    def false_positive_rates(self, workspace_id: str) -> dict[str, float]:
        counts: dict[str, list[int]] = {}
        for (ws_id, _), record in self._records.items():
            if ws_id != workspace_id:
                continue
            bucket = counts.setdefault(record.control_id, [0, 0])
            bucket[1] += 1
            if record.feedback == "false_positive":
                bucket[0] += 1
        return {cid: fp / total for cid, (fp, total) in counts.items() if total > 0}


def _paginate[T](items: Sequence[T], limit: int, offset: int) -> tuple[tuple[T, ...], PageMeta]:
    total = len(items)
    sliced = tuple(items[offset : offset + limit])
    has_more = (offset + len(sliced)) < total
    next_offset = (offset + limit) if has_more else None
    return sliced, PageMeta(
        limit=limit,
        offset=offset,
        total=total,
        has_more=has_more,
        next_offset=next_offset,
    )


@dataclass
class _StoredBundle:
    bundle_id: str
    engagement_id: str
    release: str | None
    mode: ApiRunMode
    authority: ApiAuthority
    decision: GoNoGoDecision
    canonical_bytes: bytes
    sha256: str
    signature: str
    public_key_b64: str
    stages: tuple[str, ...]
    stage_records: tuple[AuditStageRecord, ...]
    findings: tuple[DiagnosticFinding, ...]
    exceptions: tuple[ExceptionItem, ...]
    blackboard_log: tuple[AuditBlackboardEntry, ...]
    egress_audit_log: tuple[AuditEgressEvent, ...]
    created_at: datetime


@dataclass
class _WorkspaceJob:
    job_id: str
    ref: str
    councils: tuple[str, ...]
    include_paths: tuple[str, ...]
    mode: ApiRunMode
    authority: ApiAuthority
    created_at: datetime
    status: str = "queued"
    findings: list[DiagnosticFinding] = field(default_factory=list)


class _CouncilSummaryOutput(BaseModel):
    """Compact structured summary returned by a local council agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str = Field(min_length=1, max_length=500)


class DefaultEngineApiService:
    """In-process /v1 engine facade backed by catalog, councils, signer, and stores."""

    def __init__(
        self,
        *,
        mode: ApiRunMode = "local",
        authority: ApiAuthority | None = None,
        catalog_root: Path | None = None,
        councils_path: Path | None = None,
        requirements_dir: Path | None = None,
        signer: Signer | None = None,
        ledger: LedgerSink | None = None,
        feedback_store: TrustFeedbackStore | None = None,
        egress_policy: EgressPolicy | None = None,
        egress_audit_sink: InMemoryEgressAuditSink | None = None,
        now_provider: Callable[[], datetime] | None = None,
        llm_gateway_provider: Callable[[], LLMGateway | None] | None = None,
        workspace_root: Path | None = None,
    ) -> None:
        self._llm_gateway_provider = llm_gateway_provider
        env_workspace_root = os.environ.get("SDLC_WORKSPACE_ROOT")
        self._workspace_root = (
            workspace_root.resolve()
            if workspace_root is not None
            else (
                Path(env_workspace_root).resolve()
                if env_workspace_root
                else Path(__file__).resolve().parents[4]
            )
        )
        self._mode: ApiRunMode = mode
        if authority is not None:
            if mode in {"local", "model_b"} and authority == "authoritative":
                raise ValueError(f"{mode} mode cannot hold authoritative gate authority")
            self._authority: ApiAuthority = authority
        else:
            self._authority = "authoritative" if mode in {"ci", "server"} else "advisory"

        self._catalog_root = catalog_root or _DEFAULT_CATALOG_ROOT
        self._councils_path = councils_path or _DEFAULT_COUNCILS_PATH
        self._requirements_dir = requirements_dir or _DEFAULT_REQUIREMENTS_DIR
        self._signer = signer or _EphemeralDevSigner()
        self._ledger = ledger
        self._feedback_store = feedback_store or _InMemoryTrustFeedbackStore()
        self._egress_policy = egress_policy or EgressPolicy()
        self._egress_audit_sink = egress_audit_sink or InMemoryEgressAuditSink()
        self._egress_gate = EgressGate(
            DataClassifier(_NoOpDetector(), _NoOpDetector()),
            Redactor(b"e" * 32, secret_detector=_NoOpDetector(), pii_detector=_NoOpDetector()),
            self._egress_audit_sink,
            policy=self._egress_policy,
        )
        self._now = now_provider or (lambda: datetime.now(UTC))

        self._catalog_version, self._controls_index = self._load_catalog_safe()
        self._councils = self._load_councils_safe()
        self._requirements = self._load_requirements_safe()

        self._findings: dict[str, DiagnosticFinding] = {}
        self._exceptions: dict[str, ExceptionItem] = {}
        self._bundles: dict[str, _StoredBundle] = {}
        self._jobs: dict[str, _WorkspaceJob] = {}
        self._blackboard_log: list[AuditBlackboardEntry] = []
        self._notifications: dict[str, NotificationItem] = {}
        self._seed_initial_state()

    def _load_catalog_safe(self) -> tuple[str, dict[str, str]]:
        if self._catalog_root.is_dir():
            try:
                contents = load_catalog(self._catalog_root)
                titles = {c.control_id: c.title for c in (*contents.promoted, *contents.drafts)}
                return contents.catalog_version, titles
            except Exception:
                pass
        return "0.1.0", {
            "CTRL-SEC-001": "No hardcoded secrets or private keys",
            "CTRL-TRACE-001": "Requirements traceability markers present",
        }

    def _load_councils_safe(self) -> tuple[str, ...]:
        if self._councils_path.is_file():
            try:
                registry = CouncilRegistry.from_yaml(self._councils_path)
                return tuple(registry.councils.keys())
            except Exception:
                pass
        return (
            "requirements",
            "design",
            "development",
            "testing",
            "security",
            "cicd",
            "release",
            "audit",
        )

    def _load_requirements_safe(self) -> dict[str, RequirementDetail]:
        items: dict[str, RequirementDetail] = {}
        if self._requirements_dir.is_dir():
            for path in sorted(self._requirements_dir.glob("REQ-*.md")):
                req_id = path.stem
                if not re.fullmatch(r"REQ-[0-9]{3}", req_id):
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
                title = req_id
                for line in lines:
                    if line.startswith("#"):
                        title = line.lstrip("#").strip()
                        break
                controls = tuple(sorted(set(re.findall(r"CTRL-[A-Z0-9]+-[0-9]{3}", text))))
                criteria = tuple(
                    line.lstrip("-* ").strip()
                    for line in lines
                    if re.match(r"^\s*[-*]\s+", line) and len(line.strip()) > 4
                )[:10]
                items[req_id] = RequirementDetail(
                    id=req_id,
                    title=title,
                    status="active",
                    source_path=f"docs/requirements/{path.name}",
                    body=text,
                    linked_controls=controls,
                    acceptance_criteria=criteria,
                )
        if not items:
            items["REQ-001"] = RequirementDetail(
                id="REQ-001",
                title="REQ-001: Deterministic Requirements Analysis",
                status="active",
                source_path="docs/requirements/REQ-001.md",
                body="The engine shall analyze requirements deterministically.",
                linked_controls=("CTRL-SEC-001",),
                acceptance_criteria=("Requirement analysis completes in <= 500 ms.",),
            )
        return items

    def _seed_initial_state(self) -> None:
        now = self._now()
        seed_finding = DiagnosticFinding(
            id="fnd-seed-001",
            control_id="CTRL-SEC-001",
            rule_id="secret-check",
            stage="security",
            severity="warning",
            gate_action="Warn",
            status="open",
            message="Sample advisory finding from baseline workspace scan.",
            file="engine/app/main.py",
            range=DiagnosticRange(
                start=DiagnosticPosition(line=0, character=0),
                end=DiagnosticPosition(line=0, character=1),
            ),
            evidence_ref=_sha256_prefixed({"seed": "fnd-seed-001", "file": "engine/app/main.py"}),
            fingerprint=_sha256_prefixed({"rule": "secret-check", "file": "engine/app/main.py"}),
            tool="sdlc-deterministic",
            requirement_id="REQ-014",
            remediation_hint="Verify no secrets are present and add @req traceability.",
        )
        self._findings[seed_finding.id] = seed_finding
        self._feedback_store.register_findings(
            "workspace-default", [(seed_finding.id, seed_finding.control_id)]
        )

        seed_notif = NotificationItem(
            id="notif-001",
            category="gate_status",
            severity="info",
            title="Governance API v1 Ready",
            message="Local/CI governance contract initialized.",
            acknowledged=False,
            created_at=now,
        )
        self._notifications[seed_notif.id] = seed_notif

    @property
    def mode(self) -> ApiRunMode:
        return self._mode

    @property
    def authority(self) -> ApiAuthority:
        return self._authority

    def health(self) -> HealthResponse:
        return HealthResponse(status="ok", version="0.1.0", timestamp=self._now())

    def capabilities(self) -> CapabilitiesResponse:
        return CapabilitiesResponse(
            mode=self._mode,
            authority=self._authority,
            available_councils=self._councils,
            catalog_version=self._catalog_version,
        )

    def analyze_file(
        self,
        request: FileAnalysisRequest,
        principal: VerifiedPrincipal,
    ) -> FileAnalysisResponse:
        now = self._now()
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        source_text = request.content if request.content is not None else (request.diff or "")
        findings: list[DiagnosticFinding] = []

        for line_idx, line in enumerate(source_text.splitlines()):
            for control_id, rule_id, pattern in _SECRET_PATTERNS:
                match = pattern.search(line)
                if match is None:
                    continue
                finding_id = f"fnd-{uuid.uuid4().hex[:10]}"
                evidence_ref = _sha256_prefixed(
                    {
                        "file": request.file_path,
                        "line": line_idx + 1,
                        "rule_id": rule_id,
                        "control_id": control_id,
                    }
                )
                fingerprint = _sha256_prefixed(
                    {
                        "file": request.file_path,
                        "rule_id": rule_id,
                        "col": match.start(),
                    }
                )
                gate_action: GateDecisionState = (
                    "Block" if self._authority == "authoritative" else "Warn"
                )
                finding = DiagnosticFinding(
                    id=finding_id,
                    control_id=control_id,
                    rule_id=rule_id,
                    stage="security",
                    severity="error",
                    gate_action=gate_action,
                    status="open",
                    message=f"Potential secret or credential pattern detected ({rule_id}).",
                    file=request.file_path,
                    range=DiagnosticRange(
                        start=DiagnosticPosition(line=line_idx, character=match.start()),
                        end=DiagnosticPosition(line=line_idx, character=match.end()),
                    ),
                    evidence_ref=evidence_ref,
                    fingerprint=fingerprint,
                    tool="sdlc-fast-analyzer",
                    requirement_id="REQ-004",
                    remediation_hint="Remove secret literal and load from a managed secret store.",
                )
                findings.append(finding)
                self._findings[finding.id] = finding
                self._feedback_store.register_findings(
                    principal.workspace_id, [(finding.id, finding.control_id)]
                )

        if request.file_path.endswith((".py", ".ts")) and not _REQ_MARKER_RE.search(source_text):
            finding_id = f"fnd-{uuid.uuid4().hex[:10]}"
            finding = DiagnosticFinding(
                id=finding_id,
                control_id="CTRL-SEC-001",
                rule_id="missing-req-marker",
                stage="development",
                severity="information",
                gate_action="Info",
                status="open",
                message="Source file has no @req REQ-### traceability marker.",
                file=request.file_path,
                range=DiagnosticRange(
                    start=DiagnosticPosition(line=0, character=0),
                    end=DiagnosticPosition(line=0, character=1),
                ),
                evidence_ref=_sha256_prefixed(
                    {"file": request.file_path, "rule_id": "missing-req-marker"}
                ),
                fingerprint=_sha256_prefixed(
                    {"file": request.file_path, "rule_id": "missing-req-marker"}
                ),
                tool="sdlc-traceability",
                requirement_id="REQ-005",
                remediation_hint="Add a # @req REQ-### or // @req REQ-### traceability marker.",
            )
            findings.append(finding)
            self._findings[finding.id] = finding
            self._feedback_store.register_findings(
                principal.workspace_id, [(finding.id, finding.control_id)]
            )

        return FileAnalysisResponse(
            run_id=run_id,
            mode=self._mode,
            authority=self._authority,
            file_path=request.file_path,
            findings=tuple(findings),
            diagnostics_count=len(findings),
            evaluated_at=now,
        )

    def create_workspace_job(
        self,
        request: WorkspaceAnalysisRequest,
    ) -> WorkspaceAnalysisJobResponse:
        now = self._now()
        job_id = f"job-{uuid.uuid4().hex[:12]}"
        selected_councils = request.councils or self._councils[:4]
        job = _WorkspaceJob(
            job_id=job_id,
            ref=request.ref,
            councils=tuple(selected_councils),
            include_paths=request.include_paths,
            mode=self._mode,
            authority=self._authority,
            created_at=now,
            status="queued",
        )
        self._jobs[job_id] = job
        return WorkspaceAnalysisJobResponse(
            job_id=job_id,
            status="queued",
            mode=self._mode,
            authority=self._authority,
            ref=request.ref,
            councils=job.councils,
            events_url=f"/v1/analysis/workspace/{job_id}/events",
            findings=(),
            created_at=now,
        )

    def get_workspace_job(self, job_id: str) -> _WorkspaceJob:
        job = self._jobs.get(job_id)
        if job is None:
            raise ProblemException(
                status_code=404,
                title="Workspace Job Not Found",
                detail=f"Workspace analysis job {job_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/job-not-found",
                code="JOB_NOT_FOUND",
            )
        return job

    def _scan_text_findings(self, file_path: str, source_text: str) -> list[DiagnosticFinding]:
        findings: list[DiagnosticFinding] = []
        for line_idx, line in enumerate(source_text.splitlines()):
            for control_id, rule_id, pattern in _SECRET_PATTERNS:
                match = pattern.search(line)
                if match is None:
                    continue
                finding_id = f"fnd-{uuid.uuid4().hex[:10]}"
                evidence_ref = _sha256_prefixed(
                    {
                        "file": file_path,
                        "line": line_idx + 1,
                        "rule_id": rule_id,
                        "control_id": control_id,
                    }
                )
                fingerprint = _sha256_prefixed(
                    {
                        "file": file_path,
                        "rule_id": rule_id,
                        "col": match.start(),
                    }
                )
                gate_action: GateDecisionState = (
                    "Block" if self._authority == "authoritative" else "Warn"
                )
                findings.append(
                    DiagnosticFinding(
                        id=finding_id,
                        control_id=control_id,
                        rule_id=rule_id,
                        stage="security",
                        severity="error",
                        gate_action=gate_action,
                        status="open",
                        message=f"Potential secret or credential pattern detected ({rule_id}).",
                        file=file_path,
                        range=DiagnosticRange(
                            start=DiagnosticPosition(line=line_idx, character=match.start()),
                            end=DiagnosticPosition(line=line_idx, character=match.end()),
                        ),
                        evidence_ref=evidence_ref,
                        fingerprint=fingerprint,
                        tool="sdlc-fast-analyzer",
                        requirement_id="REQ-004",
                        remediation_hint=(
                            "Remove secret literal and load from a managed secret store."
                        ),
                    )
                )

        if file_path.endswith((".py", ".ts")) and not _REQ_MARKER_RE.search(source_text):
            finding_id = f"fnd-{uuid.uuid4().hex[:10]}"
            findings.append(
                DiagnosticFinding(
                    id=finding_id,
                    control_id="CTRL-SEC-001",
                    rule_id="missing-req-marker",
                    stage="development",
                    severity="information",
                    gate_action="Info",
                    status="open",
                    message="Source file has no @req REQ-### traceability marker.",
                    file=file_path,
                    range=DiagnosticRange(
                        start=DiagnosticPosition(line=0, character=0),
                        end=DiagnosticPosition(line=0, character=1),
                    ),
                    evidence_ref=_sha256_prefixed(
                        {"file": file_path, "rule_id": "missing-req-marker"}
                    ),
                    fingerprint=_sha256_prefixed(
                        {"file": file_path, "rule_id": "missing-req-marker"}
                    ),
                    tool="sdlc-traceability",
                    requirement_id="REQ-005",
                    remediation_hint=(
                        "Add a # @req REQ-### or // @req REQ-### traceability marker."
                    ),
                )
            )
        return findings

    def _run_codebase_sweep(
        self,
        include_paths: tuple[str, ...],
        rules_root: Path | None = None,
    ) -> tuple[int, bool, list[DiagnosticFinding]]:
        collection = collect_workspace_files(
            self._workspace_root,
            include_paths,
            allow_external_local_roots=(self._mode == "local"),
        )
        custom_rules = load_custom_rules(rules_root or self._workspace_root)
        all_findings: list[DiagnosticFinding] = []
        scanned_paths: set[str] = set()
        for source_file in collection.files:
            scanned_paths.add(source_file.relative_path)
            all_findings.extend(
                self._scan_text_findings(source_file.relative_path, source_file.content)
            )
            if custom_rules:
                all_findings.extend(
                    evaluate_custom_rules_on_text(
                        custom_rules,
                        source_file.relative_path,
                        source_file.content,
                    )
                )

        if scanned_paths:
            self._findings.pop("fnd-seed-001", None)
            stale_ids = [
                fid for fid, existing in self._findings.items() if existing.file in scanned_paths
            ]
            for fid in stale_ids:
                self._findings.pop(fid, None)
            for finding in all_findings:
                self._findings[finding.id] = finding
            if all_findings:
                self._feedback_store.register_findings(
                    "workspace-default",
                    [(finding.id, finding.control_id) for finding in all_findings],
                )

        all_findings.sort(
            key=lambda item: (
                0 if item.severity == "error" else 1 if item.severity == "warning" else 2,
                item.file or "",
            )
        )
        return len(collection.files), collection.truncated, all_findings

    async def stream_workspace_events(self, job_id: str) -> AsyncIterator[str]:
        job = self.get_workspace_job(job_id)
        job.status = "running"

        started = CouncilProgressEvent(
            event="job.started",
            job_id=job.job_id,
            mode=job.mode,
            authority=job.authority,
            progress_pct=0,
            message=f"Starting codebase analysis for ref {job.ref}.",
            timestamp=self._now(),
        )
        yield f"event: {started.event}\ndata: {started.model_dump_json()}\n\n"

        files_scanned, truncated, sweep_findings = await asyncio.to_thread(
            self._run_codebase_sweep,
            job.include_paths,
        )
        job.findings = list(sweep_findings)
        self._record_blackboard(
            stage="scans",
            source="workspace-scanner",
            summary=(
                f"Deterministic sweep of ref {job.ref}: scanned {files_scanned} files, "
                f"recorded {len(sweep_findings)} findings"
                + (" (capped at scan limit)." if truncated else ".")
            ),
        )

        for finding in sweep_findings[:50]:
            finding_event = CouncilProgressEvent(
                event="council.finding",
                job_id=job.job_id,
                mode=job.mode,
                authority=job.authority,
                stage=finding.stage,
                progress_pct=15,
                message=finding.message,
                finding=finding,
                timestamp=self._now(),
            )
            yield f"event: {finding_event.event}\ndata: {finding_event.model_dump_json()}\n\n"

        severity_counts: dict[str, int] = {}
        control_counts: dict[str, int] = {}
        for finding in sweep_findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1
            control_counts[finding.control_id] = control_counts.get(finding.control_id, 0) + 1
        top_findings = [
            {
                "file": f.file,
                "control_id": f.control_id,
                "severity": f.severity,
                "stage": f.stage,
                "message": f.message,
            }
            for f in sweep_findings[:8]
        ]

        gateway = self._llm_gateway_provider() if self._llm_gateway_provider is not None else None
        total = max(1, len(job.councils))
        for idx, council in enumerate(job.councils, start=1):
            pct = int((idx / (total + 1)) * 100)
            message = f"Council {council!r} completed deterministic checks."
            if gateway is not None:
                agent_id = "analyzer" if idx == 1 else "triage"
                profile: ModelProfile = "reasoning" if agent_id == "analyzer" else "fast"
                prompt = AgentPrompt(
                    agent_id=agent_id,
                    model=get_model_name(profile),
                    phase="analysis",
                    remaining_token_budget=512,
                    instructions=(
                        "Return a concise one-sentence advisory summary for this SDLC council "
                        "referencing the scanned file count and findings in the provided data. "
                        "Do not claim compliance or successful checks unless supported by the "
                        "provided data."
                    ),
                    objective="Summarize the codebase sweep findings for this council.",
                    scope="A single council progress update for this codebase analysis.",
                    stop_condition="One concise sentence in the summary field.",
                    data_block=json.dumps(
                        {
                            "council": council,
                            "ref": job.ref,
                            "deterministic_checks_completed": True,
                            "files_scanned": files_scanned,
                            "scan_truncated": truncated,
                            "findings_total": len(sweep_findings),
                            "severity_counts": severity_counts,
                            "control_counts": control_counts,
                            "top_findings": top_findings,
                        },
                        ensure_ascii=True,
                        separators=(",", ":"),
                    ),
                    context_block=(
                        "This is a local advisory update, not a blocking governance decision."
                    ),
                    enable_thinking=False,
                )
                try:
                    result = await asyncio.to_thread(
                        gateway.complete,
                        prompt,
                        _CouncilSummaryOutput,
                    )
                except (EgressBlocked, OutputValidationError, ProviderError) as exc:
                    _LOGGER.warning(
                        "LLM council summary unavailable for agent %s (%s)",
                        agent_id,
                        type(exc).__name__,
                    )
                    message = (
                        f"Council {council!r} completed deterministic checks; "
                        f"LLM summary unavailable ({type(exc).__name__})."
                    )
                else:
                    if isinstance(result, _CouncilSummaryOutput) and result.summary.strip():
                        message = (
                            f"[advisory][{agent_id}] {result.summary.strip()} "
                            "(informational only; not the gate)"
                        )
                    else:
                        _LOGGER.warning(
                            "LLM council summary returned an unexpected result for agent %s",
                            agent_id,
                        )
                        message = (
                            f"Council {council!r} completed deterministic checks; "
                            "LLM summary unavailable (invalid structured result)."
                        )
            self._record_blackboard(
                stage=council,
                source=f"council:{council}",
                summary=message,
            )
            progress = CouncilProgressEvent(
                event="council.progress",
                job_id=job.job_id,
                mode=job.mode,
                authority=job.authority,
                council=council,
                stage=council,
                progress_pct=pct,
                message=message,
                timestamp=self._now(),
            )
            yield f"event: {progress.event}\ndata: {progress.model_dump_json()}\n\n"

        job.status = "completed"
        completed = CouncilProgressEvent(
            event="job.completed",
            job_id=job.job_id,
            mode=job.mode,
            authority=job.authority,
            progress_pct=100,
            message=(
                f"Codebase council analysis completed: scanned {files_scanned} files "
                f"with {len(sweep_findings)} findings"
                + (" (capped at scan limit)." if truncated else ".")
            ),
            timestamp=self._now(),
        )
        yield f"event: {completed.event}\ndata: {completed.model_dump_json()}\n\n"

    def get_gate_status(self, ref: str) -> GateStatusResponse:
        open_findings = tuple(f for f in self._findings.values() if f.status == "open")
        has_block = any(f.gate_action == "Block" for f in open_findings)
        has_warn = any(f.gate_action == "Warn" for f in open_findings)
        decision: GateDecisionState = (
            "Block"
            if (has_block and self._authority == "authoritative")
            else ("Warn" if (has_block or has_warn) else "Info")
        )
        controls = tuple(
            GateControlStatus(
                control_id=cid,
                title=title,
                action="Warn"
                if decision == "Warn"
                else ("Block" if decision == "Block" else "Info"),
                passed=not any(
                    f.control_id == cid and f.gate_action == "Block" for f in open_findings
                ),
                evidence_refs=(_sha256_prefixed({"ref": ref, "control_id": cid}),),
            )
            for cid, title in list(self._controls_index.items())[:5]
        )
        return GateStatusResponse(
            ref=ref,
            mode=self._mode,
            authority=self._authority,
            decision=decision,
            controls=controls,
            findings=open_findings,
            evaluated_at=self._now(),
        )

    def list_requirements(self, *, limit: int, offset: int) -> RequirementListResponse:
        summaries = [
            RequirementSummary(
                id=r.id,
                title=r.title,
                status=r.status,
                source_path=r.source_path,
                linked_controls=r.linked_controls,
            )
            for r in self._requirements.values()
        ]
        items, page = _paginate(summaries, limit, offset)
        return RequirementListResponse(items=items, page=page)

    def get_requirement(self, req_id: str) -> RequirementDetail:
        req = self._requirements.get(req_id)
        if req is None:
            raise ProblemException(
                status_code=404,
                title="Requirement Not Found",
                detail=f"Requirement {req_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/requirement-not-found",
                code="REQUIREMENT_NOT_FOUND",
            )
        return req

    def analyze_requirement(
        self,
        req_id: str,
        request: RequirementAnalyzeRequest,
        principal: VerifiedPrincipal,
    ) -> RequirementAnalyzeResponse:
        req = self.get_requirement(req_id)
        text = request.requirement_text or req.body[:3900]
        analyzer = RequirementAnalyzer()
        report = analyzer.analyze(
            RequirementAnalysisRequest(
                project_scope="SDLC Governance Engine",
                business_goals=(
                    BusinessGoal(
                        goal_id="GOAL-001",
                        description="Enforce deterministic SDLC governance.",
                        evidence_ref=req.source_path,
                    ),
                ),
                requirements=(
                    RequirementInput(
                        requirement_id=req.id,
                        text=text,
                        source_ref=req.source_path,
                        acceptance_criteria=req.acceptance_criteria,
                    ),
                ),
            )
        )
        findings: list[DiagnosticFinding] = []
        for amb in report.ambiguities:
            finding = DiagnosticFinding(
                id=f"fnd-{uuid.uuid4().hex[:10]}",
                control_id="CTRL-SEC-001",
                rule_id=amb.code,
                stage="requirements",
                severity="warning",
                gate_action="Warn",
                status="open",
                message=amb.message,
                file=req.source_path,
                evidence_ref=_sha256_prefixed({"req_id": req.id, "code": amb.code}),
                fingerprint=_sha256_prefixed({"req_id": req.id, "rule": amb.code}),
                tool="sdlc-requirements-council",
                requirement_id=req.id,
                remediation_hint="Replace vague terms with measurable acceptance thresholds.",
            )
            findings.append(finding)
            self._findings[finding.id] = finding
            self._feedback_store.register_findings(
                principal.workspace_id, [(finding.id, finding.control_id)]
            )

        score = max(0, 100 - (len(findings) * 15))
        return RequirementAnalyzeResponse(
            requirement_id=req.id,
            mode=self._mode,
            authority="advisory",
            quality_score=score,
            findings=tuple(findings),
            analyzed_at=self._now(),
        )

    def get_traceability(self, req_id: str) -> TraceabilityChainResponse:
        req = self.get_requirement(req_id)
        backward = (
            TraceabilityNode(
                kind="policy",
                id="POL-SDLC-001",
                title="SDLC Governance Policy",
                locator="policies/rego/gate.rego",
            ),
        )
        forward_nodes: list[TraceabilityNode] = [
            TraceabilityNode(
                kind="control",
                id=cid,
                title=self._controls_index.get(cid, cid),
                locator=f"catalog/controls/{cid}.yaml",
            )
            for cid in req.linked_controls
        ]
        for f in self._findings.values():
            if f.requirement_id == req.id:
                forward_nodes.append(
                    TraceabilityNode(
                        kind="finding",
                        id=f.id,
                        title=f.message[:120],
                        locator=f.file,
                    )
                )
        return TraceabilityChainResponse(
            req_id=req.id,
            title=req.title,
            backward=backward,
            forward=tuple(forward_nodes),
            coverage_complete=bool(req.linked_controls),
        )

    def list_findings(
        self,
        *,
        stage: str | None,
        control: str | None,
        status: str | None,
        limit: int,
        offset: int,
    ) -> FindingsListResponse:
        filtered = [
            f
            for f in self._findings.values()
            if (stage is None or f.stage == stage)
            and (control is None or f.control_id == control)
            and (status is None or f.status == status)
        ]
        items, page = _paginate(filtered, limit, offset)
        return FindingsListResponse(
            mode=self._mode,
            authority=self._authority,
            items=items,
            page=page,
        )

    def submit_finding_feedback(
        self,
        finding_id: str,
        request: FindingFeedbackRequest,
        principal: VerifiedPrincipal,
    ) -> FindingFeedbackResponse:
        try:
            require_permission(principal, "feedback:write")
        except AuthorizationError as error:
            raise ProblemException(
                status_code=403,
                title="Forbidden",
                detail=str(error),
                problem_type="https://sdlc.dev/problems/forbidden",
                code="FORBIDDEN",
            ) from error

        finding = self._findings.get(finding_id)
        if finding is None:
            raise ProblemException(
                status_code=404,
                title="Finding Not Found",
                detail=f"Finding {finding_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/finding-not-found",
                code="FINDING_NOT_FOUND",
            )

        self._feedback_store.register_findings(
            principal.workspace_id, [(finding.id, finding.control_id)]
        )
        record = self._feedback_store.record_feedback(
            principal.workspace_id,
            finding_id,
            request.feedback,
            request.reason,
            principal.principal_id,
        )
        self._findings[finding_id] = finding.model_copy(update={"status": request.feedback})
        return FindingFeedbackResponse(
            finding_id=finding_id,
            feedback=request.feedback,
            reason=request.reason,
            recorded_by=record.principal_id,
            recorded_at=self._now(),
            false_positive_rate_by_control=self._feedback_store.false_positive_rates(
                principal.workspace_id
            ),
        )

    def create_exception(
        self,
        request: ExceptionCreateRequest,
        principal: VerifiedPrincipal,
    ) -> ExceptionItem:
        if request.expires_at <= self._now():
            raise ProblemException(
                status_code=422,
                title="Invalid Exception Expiry",
                detail="Exception expires_at must be in the future.",
                problem_type="https://sdlc.dev/problems/validation-error",
                code="INVALID_EXPIRY",
            )
        req_id = f"exc-{uuid.uuid4().hex[:10]}"
        item = ExceptionItem(
            request_id=req_id,
            control_id=request.control_id,
            finding_id=request.finding_id,
            requested_by=principal.principal_id,
            approver_id=None,
            reason=request.reason,
            expires_at=request.expires_at,
            status="pending",
            evidence_ref=_sha256_prefixed(
                {
                    "request_id": req_id,
                    "requested_by": principal.principal_id,
                    "reason": request.reason,
                }
            ),
            effective=False,
        )
        self._exceptions[req_id] = item
        if self._ledger is not None:
            self._ledger.append(
                "exception_requested",
                {"request_id": req_id, "control_id": request.control_id},
                self._now().isoformat(),
                actor=principal.principal_id,
                reasoning="Exception requested via /v1/exceptions.",
            )
        return item

    def approve_exception(
        self,
        exception_id: str,
        request: ExceptionApproveRequest,
        principal: VerifiedPrincipal,
    ) -> ExceptionItem:
        del request
        existing = self._exceptions.get(exception_id)
        if existing is None:
            raise ProblemException(
                status_code=404,
                title="Exception Not Found",
                detail=f"Exception {exception_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/exception-not-found",
                code="EXCEPTION_NOT_FOUND",
            )
        try:
            require_role(
                principal,
                ("tech_lead", "security_engineer", "release_manager", "compliance_officer"),
            )
            require_permission(principal, "approval:write")
        except AuthorizationError as error:
            raise ProblemException(
                status_code=403,
                title="Forbidden",
                detail=str(error),
                problem_type="https://sdlc.dev/problems/forbidden",
                code="FORBIDDEN",
            ) from error
        if existing.requested_by == principal.principal_id:
            raise ProblemException(
                status_code=403,
                title="Separation of Duty Violation",
                detail="Exception requester cannot approve their own exception.",
                problem_type="https://sdlc.dev/problems/separation-of-duty",
                code="SEPARATION_OF_DUTY",
            )
        approved = existing.model_copy(
            update={
                "approver_id": principal.principal_id,
                "status": "approved",
                "effective": existing.expires_at > self._now(),
            }
        )
        self._exceptions[exception_id] = approved
        if self._ledger is not None:
            self._ledger.append(
                "exception_approved",
                {"request_id": exception_id, "approver_id": principal.principal_id},
                self._now().isoformat(),
                actor=principal.principal_id,
                reasoning="Exception approved via /v1/exceptions/{id}/approve.",
            )
        return approved

    def list_exceptions(self, *, limit: int, offset: int) -> ExceptionListResponse:
        items, page = _paginate(list(self._exceptions.values()), limit, offset)
        return ExceptionListResponse(items=items, page=page)

    def get_go_no_go_report(self, release: str) -> GoNoGoReportResponse:
        gate = self.get_gate_status(release)
        has_block = any(f.gate_action == "Block" for f in gate.findings)
        decision: GoNoGoDecision = (
            "no_go" if has_block else ("conditional" if gate.findings else "go")
        )
        payload_bytes = rfc8785.dumps(
            {
                "release": release,
                "decision": decision,
                "mode": self._mode,
                "authority": self._authority,
            }
        )
        signature = base64.b64encode(self._signer.sign(payload_bytes)).decode("ascii")
        return GoNoGoReportResponse(
            release=release,
            mode=self._mode,
            authority=self._authority,
            decision=decision,
            summary=(
                f"Release {release!r} evaluated as {decision} in "
                f"{self._mode} ({self._authority}) mode."
            ),
            controls=gate.controls,
            findings=gate.findings,
            exceptions=tuple(self._exceptions.values()),
            generated_at=self._now(),
            signature=signature,
        )

    def _record_blackboard(self, *, stage: str, source: str, summary: str) -> None:
        self._blackboard_log.append(
            AuditBlackboardEntry(
                entry_id=f"bb-{uuid.uuid4().hex[:10]}",
                stage=stage,
                source=source,
                summary=summary,
                timestamp=self._now(),
            )
        )
        if len(self._blackboard_log) > 200:
            self._blackboard_log = self._blackboard_log[-200:]

    def _collect_egress_audit_events(self, fallback_ts: datetime) -> tuple[AuditEgressEvent, ...]:
        raw_records: Sequence[object] = (
            getattr(self._egress_audit_sink, "records", None)
            or getattr(self._egress_audit_sink, "events", None)
            or getattr(self._egress_audit_sink, "entries", None)
            or ()
        )
        events: list[AuditEgressEvent] = []
        for idx, rec in enumerate(raw_records):
            ts_val = getattr(rec, "timestamp", None)
            ts = ts_val if isinstance(ts_val, datetime) else fallback_ts
            events.append(
                AuditEgressEvent(
                    request_id=str(getattr(rec, "request_id", f"egress-{idx + 1}")),
                    consumer=str(getattr(rec, "consumer", "unknown")),
                    allowed=bool(getattr(rec, "allowed", False)),
                    reason_code=str(getattr(rec, "reason_code", "RECORDED")),
                    timestamp=ts,
                )
            )
        return tuple(events)

    def _build_stage_records(
        self,
        findings: Sequence[DiagnosticFinding],
        exceptions: Sequence[ExceptionItem],
        go_no_go: GoNoGoReportResponse,
    ) -> tuple[AuditStageRecord, ...]:
        stage_map: dict[str, set[str]] = {
            "requirements": {"requirements"},
            "design": {"design"},
            "code": {"development", "code", "review"},
            "tests": {"testing", "tests"},
            "scans": {"security", "scans", "ci_cd"},
        }
        records: list[AuditStageRecord] = []
        for stage_name in ("requirements", "design", "code", "tests", "scans"):
            matched = [f for f in findings if f.stage in stage_map[stage_name]]
            open_items = [f for f in matched if f.status == "open"]
            if any(f.gate_action == "Block" for f in open_items):
                status: Literal["pass", "warn", "block", "info"] = "block"
            elif any(
                f.gate_action == "Warn" or f.severity in {"error", "warning"}
                for f in open_items
            ):
                status = "warn"
            elif open_items:
                status = "info"
            else:
                status = "pass"
            summary = (
                f"{len(open_items)} open finding(s) recorded."
                if open_items
                else "No open findings recorded."
            )
            records.append(
                AuditStageRecord(
                    stage=stage_name,
                    status=status,
                    findings_count=len(matched),
                    summary=summary,
                )
            )

        pending_exc = [e for e in exceptions if e.status == "pending"]
        approved_exc = [e for e in exceptions if e.status == "approved"]
        records.append(
            AuditStageRecord(
                stage="approvals",
                status="warn" if pending_exc else "pass",
                findings_count=len(pending_exc),
                summary=(
                    f"{len(approved_exc)} approved, {len(pending_exc)} pending exception(s)."
                ),
            )
        )

        decision_lower = str(go_no_go.decision).lower()
        release_status: Literal["pass", "warn", "block", "info"] = (
            "pass" if decision_lower == "go" else "block"
        )
        records.append(
            AuditStageRecord(
                stage="release",
                status=release_status,
                findings_count=len(go_no_go.findings),
                summary=go_no_go.summary,
            )
        )
        return tuple(records)

    def create_evidence_bundle(
        self,
        request: EvidenceBundleCreateRequest,
    ) -> EvidenceBundleCreateResponse:
        now = self._now()
        bundle_id = f"bnd-{uuid.uuid4().hex[:12]}"
        stages = (
            "requirements",
            "design",
            "code",
            "tests",
            "scans",
            "approvals",
            "release",
        )
        release_label = request.release or "current"
        go_no_go = self.get_go_no_go_report(release_label)
        findings = tuple(
            sorted(
                self._findings.values(),
                key=lambda item: (
                    0 if item.severity == "error" else 1 if item.severity == "warning" else 2,
                    item.file or "",
                    item.id,
                ),
            )
        )
        exceptions = tuple(self._exceptions.values())
        stage_records = self._build_stage_records(findings, exceptions, go_no_go)
        blackboard_entries = (
            tuple(self._blackboard_log)
            if self._blackboard_log
            else (
                AuditBlackboardEntry(
                    entry_id=f"bb-{uuid.uuid4().hex[:10]}",
                    stage="audit",
                    source="engine-snapshot",
                    summary=(
                        f"Captured governance snapshot ({len(findings)} findings, "
                        f"{len(exceptions)} exceptions). Run @sdlc /analyze-codebase to "
                        "append full repository council logs."
                    ),
                    timestamp=now,
                ),
            )
        )
        egress_events = self._collect_egress_audit_events(now)
        public_key_b64 = base64.b64encode(self._signer.public_key).decode("ascii")

        manifest = {
            "bundle_id": bundle_id,
            "engagement_id": request.engagement_id,
            "release": request.release,
            "mode": self._mode,
            "authority": self._authority,
            "decision": go_no_go.decision,
            "stages": list(stages),
            "stage_records": [r.model_dump(mode="json") for r in stage_records],
            "findings": [f.model_dump(mode="json") for f in findings],
            "exceptions": [e.model_dump(mode="json") for e in exceptions],
            "blackboard_log": [b.model_dump(mode="json") for b in blackboard_entries],
            "egress_audit_log": [g.model_dump(mode="json") for g in egress_events],
            "public_key_b64": public_key_b64,
            "created_at": now.isoformat(),
        }
        canonical = rfc8785.dumps(manifest)
        digest = hashlib.sha256(canonical).hexdigest()
        sig = base64.b64encode(self._signer.sign(canonical)).decode("ascii")
        self._bundles[bundle_id] = _StoredBundle(
            bundle_id=bundle_id,
            engagement_id=request.engagement_id,
            release=request.release,
            mode=self._mode,
            authority=self._authority,
            decision=go_no_go.decision,
            canonical_bytes=canonical,
            sha256=digest,
            signature=sig,
            public_key_b64=public_key_b64,
            stages=stages,
            stage_records=stage_records,
            findings=findings,
            exceptions=exceptions,
            blackboard_log=blackboard_entries,
            egress_audit_log=egress_events,
            created_at=now,
        )
        return EvidenceBundleCreateResponse(
            bundle_id=bundle_id,
            engagement_id=request.engagement_id,
            sha256=digest,
            signature=sig,
            stage_count=len(stages),
            created_at=now,
        )

    def get_evidence_bundle_report(self, bundle_id: str) -> EvidenceBundleReportResponse:
        bundle = self._bundles.get(bundle_id)
        if bundle is None:
            raise ProblemException(
                status_code=404,
                title="Evidence Bundle Not Found",
                detail=f"Evidence bundle {bundle_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/bundle-not-found",
                code="BUNDLE_NOT_FOUND",
            )
        return EvidenceBundleReportResponse(
            bundle_id=bundle.bundle_id,
            engagement_id=bundle.engagement_id,
            release=bundle.release,
            mode=bundle.mode,
            authority=bundle.authority,
            decision=bundle.decision,
            sha256=bundle.sha256,
            signature=bundle.signature,
            public_key_b64=bundle.public_key_b64,
            canonical_json=bundle.canonical_bytes.decode("utf-8"),
            stages=bundle.stage_records,
            findings=bundle.findings,
            exceptions=bundle.exceptions,
            blackboard_log=bundle.blackboard_log,
            egress_audit_log=bundle.egress_audit_log,
            created_at=bundle.created_at,
        )

    def verify_evidence_bundle(self, bundle_id: str) -> EvidenceBundleVerifyResponse:
        bundle = self._bundles.get(bundle_id)
        if bundle is None:
            raise ProblemException(
                status_code=404,
                title="Evidence Bundle Not Found",
                detail=f"Evidence bundle {bundle_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/bundle-not-found",
                code="BUNDLE_NOT_FOUND",
            )
        recomputed = hashlib.sha256(bundle.canonical_bytes).hexdigest()
        errors: list[str] = []
        if recomputed != bundle.sha256:
            errors.append("SHA-256 digest mismatch")
        try:
            sig_bytes = base64.b64decode(bundle.signature)
            pub_key = self._signer.public_key
            Ed25519PublicKey.from_public_bytes(pub_key).verify(sig_bytes, bundle.canonical_bytes)
        except Exception:
            errors.append("Ed25519 signature verification failed")

        return EvidenceBundleVerifyResponse(
            bundle_id=bundle_id,
            valid=len(errors) == 0,
            sha256=bundle.sha256,
            verified_stages=bundle.stages,
            errors=tuple(errors),
            verified_at=self._now(),
        )

    def _resolve_project_root(self, requested_root: str | None) -> Path:
        if requested_root and requested_root.strip() and "\x00" not in requested_root:
            try:
                candidate = Path(requested_root.strip()).expanduser()
                if self._mode == "local" and candidate.exists() and candidate.is_dir():
                    return candidate.resolve()
            except (OSError, ValueError):
                return self._workspace_root
        return self._workspace_root

    def _run_semantic_alignment_check(
        self,
        target_root: Path,
        summary_objs: Sequence[object],
        summary_reqs: Sequence[object],
    ) -> list[DiagnosticFinding]:
        gateway = (
            self._llm_gateway_provider() if self._llm_gateway_provider is not None else None
        )
        if gateway is None or (not summary_objs and not summary_reqs):
            return []
        desc_path = target_root / "docs" / "sdlc" / "ProjectDescription.md"
        if not desc_path.exists():
            return []
        desc_text = desc_path.read_text(encoding="utf-8", errors="ignore").strip()[:1500]
        if not desc_text:
            return []

        obj_items = [
            {"id": str(getattr(o, "obj_id", "")), "text": str(getattr(o, "text", ""))}
            for o in summary_objs[:20]
        ]
        req_items = [
            {
                "id": str(getattr(r, "req_id", "")),
                "parent_obj_id": getattr(r, "parent_obj_id", None),
                "text": str(getattr(r, "text", "")),
            }
            for r in summary_reqs[:30]
        ]

        class _SemanticIssue(BaseModel):
            model_config = ConfigDict(extra="ignore")
            item_id: str
            reason: str
            severity: Literal["error", "warning"] = "error"

        class _SemanticAlignmentReport(BaseModel):
            model_config = ConfigDict(extra="ignore")
            issues: list[_SemanticIssue] = Field(default_factory=list)

        profile: ModelProfile = "reasoning"
        prompt = AgentPrompt(
            agent_id="analyzer",
            model=get_model_name(profile),
            phase="analysis",
            remaining_token_budget=512,
            instructions=(
                "Evaluate whether each Project Objective (OBJ-xxx) is realistic, proportional, "
                "and aligned with the Project Description, and whether each Requirement (REQ-xxx) "
                "is feasible and aligned with its parent Objective and Project Description. "
                "Flag extreme over-engineering, infeasible scope (e.g., building an AGI model "
                "just to print Hello World), or unrelated goals. "
                "Return JSON matching the schema with an empty issues list if everything aligns."
            ),
            objective="Detect infeasible or misaligned project objectives and requirements.",
            scope="ProjectDescription.md, ProjectObjective.md, and Requirements.md alignment.",
            stop_condition="Return a JSON object with an issues list.",
            data_block=json.dumps(
                {
                    "project_description": desc_text,
                    "objectives": obj_items,
                    "requirements": req_items,
                },
                ensure_ascii=True,
                separators=(",", ":"),
            ),
            context_block="Advisory requirements feasibility and scope-alignment check.",
            enable_thinking=False,
        )
        try:
            result = gateway.complete(prompt, _SemanticAlignmentReport)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("Semantic alignment check skipped: %s", exc)
            return []
        if not isinstance(result, _SemanticAlignmentReport):
            return []

        semantic_findings: list[DiagnosticFinding] = []
        for issue in result.issues[:10]:
            is_req = issue.item_id.upper().startswith("REQ-")
            file_rel = (
                "docs/sdlc/Requirements.md" if is_req else "docs/sdlc/ProjectObjective.md"
            )
            digest = hashlib.sha256(
                f"CTRL-REQ-005:{issue.item_id}:{issue.reason}".encode()
            ).hexdigest()
            semantic_findings.append(
                DiagnosticFinding(
                    id=f"fnd-{uuid.uuid4().hex[:10]}",
                    control_id="CTRL-REQ-005",
                    rule_id="semantic_feasibility_alignment",
                    stage="requirements",
                    severity=issue.severity,
                    gate_action="Block" if issue.severity == "error" else "Warn",
                    status="open",
                    message=f"{issue.item_id} feasibility/alignment issue: {issue.reason}",
                    file=file_rel,
                    range=DiagnosticRange(
                        start=DiagnosticPosition(line=0, character=0),
                        end=DiagnosticPosition(line=0, character=80),
                    ),
                    evidence_ref=f"sha256:{digest}",
                    fingerprint=f"sha256:{digest}",
                    tool="sdlc-project-governance",
                    requirement_id=issue.item_id.upper() if is_req else None,
                    remediation_hint=(
                        "Revise the objective/requirement so it is feasible and proportional "
                        "to ProjectDescription.md."
                    ),
                )
            )
        return semantic_findings

    def init_project(self, request: ProjectInitRequest) -> ProjectInitResponse:
        target_root = self._resolve_project_root(request.workspace_root)
        rule_obj: CustomRule | None = None
        if request.custom_rule is not None:
            cr = request.custom_rule
            rule_obj = CustomRule(
                rule_id=cr.rule_id or "",
                title=cr.title,
                pattern=cr.pattern,
                severity=cr.severity,
                gate_action=cr.gate_action,
                stage=cr.stage,
                message=cr.message,
            )
        created, rules = init_project_governance(
            target_root,
            project_name=request.project_name,
            description=request.description,
            custom_rule=rule_obj,
        )
        self._record_blackboard(
            stage="requirements",
            source="project-init",
            summary=(
                f"Initialized SDLC governance ({len(created)} file(s) created, "
                f"{len(rules)} custom rule(s) active)."
            ),
        )
        return ProjectInitResponse(
            created_files=created,
            custom_rules_count=len(rules),
            message=(
                f"Initialized {len(created)} governance file(s). "
                "Edit docs/sdlc/ProjectDescription.md, ProjectObjective.md, and Requirements.md, "
                "then run @sdlc /requirements."
            ),
        )

    def add_project_custom_rule(
        self,
        request: CustomComplianceRuleInput,
    ) -> AddCustomRuleResponse:
        target_root = self._resolve_project_root(request.workspace_root)
        stored = add_custom_rule(
            target_root,
            CustomRule(
                rule_id=request.rule_id or "",
                title=request.title,
                pattern=request.pattern,
                severity=request.severity,
                gate_action=request.gate_action,
                stage=request.stage,
                message=request.message,
            ),
        )
        include_paths = (str(target_root),) if target_root != self._workspace_root else ()
        files_scanned, _truncated, all_findings = self._run_codebase_sweep(
            include_paths,
            rules_root=target_root,
        )
        rule_findings = tuple(f for f in all_findings if f.control_id == stored.rule_id)
        self._record_blackboard(
            stage=stored.stage,
            source=f"custom-rule:{stored.rule_id}",
            summary=(
                f"Added custom rule {stored.rule_id} ({stored.title}) and scanned "
                f"{files_scanned} file(s): {len(rule_findings)} violation(s) found."
            ),
        )
        return AddCustomRuleResponse(
            rule_id=stored.rule_id,
            title=stored.title,
            files_scanned=files_scanned,
            findings=rule_findings,
        )

    def validate_project_requirements_stage(
        self,
        request: ProjectRequirementsValidateRequest,
    ) -> ProjectRequirementsValidateResponse:
        target_root = self._resolve_project_root(request.workspace_root)
        summary = validate_project_requirements(
            target_root,
            explain_target=request.explain_target,
        )
        semantic_findings = self._run_semantic_alignment_check(
            target_root,
            summary.objectives,
            summary.requirements,
        )
        combined_findings = (*summary.findings, *semantic_findings)
        stale_ids = [
            fid
            for fid, item in self._findings.items()
            if item.tool == "sdlc-project-governance"
        ]
        for fid in stale_ids:
            self._findings.pop(fid, None)
        for finding in combined_findings:
            self._findings[finding.id] = finding
        self._record_blackboard(
            stage="requirements",
            source="requirements-validator",
            summary=(
                f"Validated {len(summary.objectives)} objective(s) and "
                f"{len(summary.requirements)} requirement(s); "
                f"added={len(summary.added_requirements)}, "
                f"removed={len(summary.removed_requirements)}, "
                f"findings={len(combined_findings)}."
            ),
        )
        return ProjectRequirementsValidateResponse(
            mode=self._mode,
            authority=self._authority,
            objectives_count=len(summary.objectives),
            requirements_count=len(summary.requirements),
            added_requirements=summary.added_requirements,
            removed_requirements=summary.removed_requirements,
            unaddressed_in_design=summary.unaddressed_in_design,
            stale_in_design=summary.stale_in_design,
            findings=combined_findings,
            explanation=summary.explanation,
        )

    def get_principal_profile(self, session: AuthenticatedSession) -> PrincipalProfileResponse:
        p = session.principal
        return PrincipalProfileResponse(
            principal_id=p.principal_id,
            principal_type=p.principal_type,
            workspace_id=p.workspace_id,
            roles=tuple(sorted(p.roles)),
            permissions=principal_permissions_for_roles(p.roles, p.permissions, p.principal_type),
            auth_method=session.auth_method,
        )

    def list_roles(self) -> RolesListResponse:
        defs = tuple(
            RoleDefinition(
                role=role,
                permissions=tuple(sorted(ROLE_PERMISSIONS[role])),
            )
            for role in principal_summary_roles()
        )
        return RolesListResponse(roles=defs)

    def list_notifications(self, *, limit: int, offset: int) -> NotificationsListResponse:
        items, page = _paginate(list(self._notifications.values()), limit, offset)
        return NotificationsListResponse(items=items, page=page)

    def ack_notification(
        self,
        notification_id: str,
        principal: VerifiedPrincipal,
    ) -> NotificationAckResponse:
        notif = self._notifications.get(notification_id)
        if notif is None:
            raise ProblemException(
                status_code=404,
                title="Notification Not Found",
                detail=f"Notification {notification_id!r} was not found.",
                problem_type="https://sdlc.dev/problems/notification-not-found",
                code="NOTIFICATION_NOT_FOUND",
            )
        now = self._now()
        self._notifications[notification_id] = notif.model_copy(
            update={
                "acknowledged": True,
                "acknowledged_by": principal.principal_id,
                "acknowledged_at": now,
            }
        )
        return NotificationAckResponse(
            notification_id=notification_id,
            acknowledged=True,
            acknowledged_by=principal.principal_id,
            acknowledged_at=now,
        )

    def get_egress_policy(self) -> EgressPolicyResponse:
        events = tuple(self._egress_audit_sink.entries[-50:])
        return EgressPolicyResponse(
            policy=self._egress_policy,
            recent_events=events,
            total_events=len(self._egress_audit_sink.entries),
            read_only=True,
        )

    def prepare_egress(
        self,
        request: EgressPrepareRequest,
        principal: VerifiedPrincipal,
    ) -> EgressPrepareResponse:
        try:
            require_permission(principal, "egress:prepare")
        except AuthorizationError as error:
            raise ProblemException(
                status_code=403,
                title="Forbidden",
                detail=str(error),
                problem_type="https://sdlc.dev/problems/forbidden",
                code="FORBIDDEN",
            ) from error
        try:
            validated_payload = validate_json_value(request.payload)
            decision = self._egress_gate.prepare(
                EgressRequest(
                    request_id=request.request_id,
                    consumer=request.consumer,
                    repository_label=request.repository_label,
                    paths=request.paths,
                    payload=validated_payload,
                    snippet=request.snippet,
                    workspace_snippets_opt_in=request.workspace_snippets_opt_in,
                    zero_retention_terms_verified=request.zero_retention_terms_verified,
                )
            )
        except Exception as error:
            raise ProblemException(
                status_code=422,
                title="Invalid Egress Payload",
                detail=str(error),
                problem_type="https://sdlc.dev/problems/validation-error",
                code="INVALID_EGRESS_PAYLOAD",
            ) from error
        return EgressPrepareResponse(
            request_id=decision.request_id,
            allowed=decision.allowed,
            consumer=decision.consumer,
            classification=decision.classification,
            payload=decision.payload,
            output_bytes=decision.output_bytes,
            redaction_count=decision.redaction_count,
            reason_code=decision.reason_code,
        )

    def dump_openapi_json(self, app_schema: dict[str, object]) -> str:
        return json.dumps(app_schema, indent=2, sort_keys=False) + "\n"
