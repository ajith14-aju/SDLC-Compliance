"""Project governance scaffolding, OBJ/REQ hierarchy, drift detection, and custom rules."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from app.api.v1.models import DiagnosticFinding, DiagnosticPosition, DiagnosticRange

SeverityLevel = Literal["error", "warning", "information", "hint"]
GateActionLevel = Literal["Block", "Warn", "Info"]

SDLC_DOCS_DIR = Path("docs") / "sdlc"
PROJECT_DESC_FILE = SDLC_DOCS_DIR / "ProjectDescription.md"
PROJECT_OBJ_FILE = SDLC_DOCS_DIR / "ProjectObjective.md"
REQUIREMENTS_FILE = SDLC_DOCS_DIR / "Requirements.md"
SDLC_META_DIR = Path(".sdlc")
CUSTOM_RULES_FILE = SDLC_META_DIR / "custom-rules.json"
STATE_SNAPSHOT_FILE = SDLC_META_DIR / "state-snapshot.json"

_CONTROL_ID_RE = re.compile(r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
_OBJ_LINE_RE = re.compile(r"^\s*[-*]\s+(?:\[(OBJ-\d{3,})\]\s*)?(.+?)\s*$")
_REQ_LINE_RE = re.compile(
    r"^\s*[-*]\s+(?:\[(REQ-\d{3,})\]\s*)?(?:\((OBJ-\d{3,})\)\s*)?(.+?)\s*$"
)
_REQ_REF_RE = re.compile(r"\b(REQ-\d{3,})\b")
_WORD_RE = re.compile(r"[a-zA-Z0-9]{4,}")
_STOPWORDS = frozenset(
    {
        "this",
        "that",
        "with",
        "from",
        "must",
        "shall",
        "should",
        "will",
        "have",
        "into",
        "your",
        "their",
        "about",
        "project",
        "system",
        "users",
        "user",
        "ensure",
        "provide",
        "support",
    }
)


@dataclass(frozen=True)
class CustomRule:
    rule_id: str
    title: str
    pattern: str
    severity: SeverityLevel
    gate_action: GateActionLevel
    stage: str
    message: str


@dataclass(frozen=True)
class ParsedObjective:
    obj_id: str
    text: str
    line: int


@dataclass(frozen=True)
class ParsedRequirement:
    req_id: str
    parent_obj_id: str | None
    text: str
    line: int


@dataclass(frozen=True)
class ProjectValidationSummary:
    objectives: tuple[ParsedObjective, ...]
    requirements: tuple[ParsedRequirement, ...]
    added_objectives: tuple[str, ...]
    removed_objectives: tuple[str, ...]
    added_requirements: tuple[str, ...]
    removed_requirements: tuple[str, ...]
    unaddressed_in_design: tuple[str, ...]
    stale_in_design: tuple[str, ...]
    findings: tuple[DiagnosticFinding, ...]
    explanation: str | None


def _normalize_severity(raw: object) -> SeverityLevel:
    val = str(raw).strip().lower()
    if val == "error":
        return "error"
    if val == "warning":
        return "warning"
    if val in {"information", "info"}:
        return "information"
    if val == "hint":
        return "hint"
    return "warning"


def _normalize_gate_action(raw: object) -> GateActionLevel:
    val = str(raw).strip()
    if val == "Block":
        return "Block"
    if val == "Info":
        return "Info"
    return "Warn"


def _normalize_control_id(raw: str | None, fallback_index: int) -> str:
    candidate = (raw or "").strip().upper()
    if _CONTROL_ID_RE.match(candidate):
        return candidate
    return f"CTRL-CUSTOM-{fallback_index:03d}"


def _tokens(text: str) -> set[str]:
    return {w.lower() for w in _WORD_RE.findall(text) if w.lower() not in _STOPWORDS}


def _make_finding(
    *,
    control_id: str,
    rule_id: str,
    stage: str,
    severity: SeverityLevel,
    gate_action: GateActionLevel,
    message: str,
    file_path: str,
    line: int = 0,
    requirement_id: str | None = None,
    remediation_hint: str | None = None,
) -> DiagnosticFinding:
    raw_key = f"{control_id}:{rule_id}:{file_path}:{line}:{message}".encode()
    digest = hashlib.sha256(raw_key).hexdigest()
    return DiagnosticFinding(
        id=f"fnd-{uuid.uuid4().hex[:10]}",
        control_id=control_id,
        rule_id=rule_id,
        stage=stage,
        severity=severity,
        gate_action=gate_action,
        status="open",
        message=message,
        file=file_path,
        range=DiagnosticRange(
            start=DiagnosticPosition(line=max(0, line), character=0),
            end=DiagnosticPosition(line=max(0, line), character=80),
        ),
        evidence_ref=f"sha256:{digest}",
        fingerprint=f"sha256:{digest}",
        tool="sdlc-project-governance",
        requirement_id=requirement_id,
        remediation_hint=remediation_hint,
    )


def init_project_governance(
    workspace_root: Path,
    *,
    project_name: str = "New Project",
    description: str | None = None,
    custom_rule: CustomRule | None = None,
) -> tuple[tuple[str, ...], tuple[CustomRule, ...]]:
    """Scaffold the 3 SDLC governance docs and optional custom rule file."""
    created: list[str] = []
    docs_dir = workspace_root / SDLC_DOCS_DIR
    meta_dir = workspace_root / SDLC_META_DIR
    docs_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)

    desc_path = workspace_root / PROJECT_DESC_FILE
    if not desc_path.exists():
        body = (
            description.strip()
            if description and description.strip()
            else f"{project_name} delivers a governed, compliant software solution."
        )
        desc_path.write_text(
            f"# Project Description\n\n{body}\n\n"
            "## Scope & Stakeholders\n"
            "- Define core users, boundaries, and compliance expectations here.\n",
            encoding="utf-8",
        )
        created.append(PROJECT_DESC_FILE.as_posix())

    obj_path = workspace_root / PROJECT_OBJ_FILE
    if not obj_path.exists():
        obj_path.write_text(
            "# Project Objectives\n\n"
            "<!-- Each bullet is auto-assigned an Objective ID ([OBJ-001]) on validation. -->\n"
            "- [OBJ-001] Deliver secure and auditable core workflows aligned with the project "
            "description.\n",
            encoding="utf-8",
        )
        created.append(PROJECT_OBJ_FILE.as_posix())

    req_path = workspace_root / REQUIREMENTS_FILE
    if not req_path.exists():
        req_path.write_text(
            "# Project Requirements\n\n"
            "<!-- Format: - [REQ-001] (OBJ-001) Requirement with measurable criteria. -->\n"
            "- [REQ-001] (OBJ-001) All state-changing API endpoints must enforce authentication "
            "and emit tamper-evident audit logs.\n",
            encoding="utf-8",
        )
        created.append(REQUIREMENTS_FILE.as_posix())

    rules_path = workspace_root / CUSTOM_RULES_FILE
    if not rules_path.exists():
        rules_path.write_text(json.dumps({"rules": []}, indent=2) + "\n", encoding="utf-8")
        created.append(CUSTOM_RULES_FILE.as_posix())

    if custom_rule is not None:
        add_custom_rule(workspace_root, custom_rule)

    return tuple(created), load_custom_rules(workspace_root)


def load_custom_rules(workspace_root: Path) -> tuple[CustomRule, ...]:
    rules_path = workspace_root / CUSTOM_RULES_FILE
    if not rules_path.exists():
        return ()
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ()
    items = raw.get("rules", []) if isinstance(raw, dict) else []
    loaded: list[CustomRule] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        pattern = str(item.get("pattern", "")).strip()
        if not pattern:
            continue
        loaded.append(
            CustomRule(
                rule_id=_normalize_control_id(str(item.get("rule_id", "")), len(loaded) + 1),
                title=str(item.get("title") or "Custom Compliance Rule"),
                pattern=pattern,
                severity=_normalize_severity(item.get("severity", "warning")),
                gate_action=_normalize_gate_action(item.get("gate_action", "Warn")),
                stage=str(item.get("stage") or "security"),
                message=str(item.get("message") or f"Custom rule violation: {pattern}"),
            )
        )
    return tuple(loaded)


def add_custom_rule(workspace_root: Path, rule: CustomRule) -> CustomRule:
    meta_dir = workspace_root / SDLC_META_DIR
    meta_dir.mkdir(parents=True, exist_ok=True)
    existing = list(load_custom_rules(workspace_root))
    rule_id = _normalize_control_id(rule.rule_id, len(existing) + 1)
    stored = CustomRule(
        rule_id=rule_id,
        title=rule.title,
        pattern=rule.pattern,
        severity=_normalize_severity(rule.severity),
        gate_action=_normalize_gate_action(rule.gate_action),
        stage=rule.stage,
        message=rule.message,
    )
    updated = [r for r in existing if r.rule_id != stored.rule_id]
    updated.append(stored)
    payload = {
        "updated_at": datetime.now(tz=UTC).isoformat(),
        "rules": [
            {
                "rule_id": r.rule_id,
                "title": r.title,
                "pattern": r.pattern,
                "severity": r.severity,
                "gate_action": r.gate_action,
                "stage": r.stage,
                "message": r.message,
            }
            for r in updated
        ],
    }
    (workspace_root / CUSTOM_RULES_FILE).write_text(
        json.dumps(payload, indent=2) + "\n",
        encoding="utf-8",
    )
    return stored


def evaluate_custom_rules_on_text(
    rules: tuple[CustomRule, ...],
    file_path: str,
    content: str,
) -> list[DiagnosticFinding]:
    if not rules or file_path.startswith(".sdlc/"):
        return []
    findings: list[DiagnosticFinding] = []
    lines = content.splitlines()
    for rule in rules:
        try:
            regex = re.compile(rule.pattern, re.IGNORECASE)
        except re.error:
            regex = re.compile(re.escape(rule.pattern), re.IGNORECASE)
        for idx, line in enumerate(lines):
            if regex.search(line):
                findings.append(
                    _make_finding(
                        control_id=rule.rule_id,
                        rule_id=f"custom:{rule.rule_id}",
                        stage=rule.stage,
                        severity=rule.severity,
                        gate_action=rule.gate_action,
                        message=f"{rule.title}: {rule.message}",
                        file_path=file_path,
                        line=idx,
                        remediation_hint=f"Satisfy custom rule {rule.rule_id} ({rule.pattern}).",
                    )
                )
                break
    return findings


def _assign_and_parse_objectives(obj_path: Path) -> tuple[ParsedObjective, ...]:
    if not obj_path.exists():
        return ()
    lines = obj_path.read_text(encoding="utf-8").splitlines()
    used_nums: set[int] = set()
    for line in lines:
        m = _OBJ_LINE_RE.match(line)
        if m and m.group(1):
            used_nums.add(int(m.group(1).split("-")[1]))

    next_num = 1
    changed = False
    parsed: list[ParsedObjective] = []
    new_lines: list[str] = []
    for idx, line in enumerate(lines):
        m = _OBJ_LINE_RE.match(line)
        if m and not line.lstrip().startswith("<!--"):
            obj_id = m.group(1)
            text = m.group(2).strip()
            if not obj_id:
                while next_num in used_nums:
                    next_num += 1
                obj_id = f"OBJ-{next_num:03d}"
                used_nums.add(next_num)
                new_lines.append(f"- [{obj_id}] {text}")
                changed = True
            else:
                new_lines.append(line)
            parsed.append(ParsedObjective(obj_id=obj_id, text=text, line=idx))
        else:
            new_lines.append(line)

    if changed:
        obj_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return tuple(parsed)


def _assign_and_parse_requirements(req_path: Path) -> tuple[ParsedRequirement, ...]:
    if not req_path.exists():
        return ()
    lines = req_path.read_text(encoding="utf-8").splitlines()
    used_nums: set[int] = set()
    for line in lines:
        m = _REQ_LINE_RE.match(line)
        if m and m.group(1):
            used_nums.add(int(m.group(1).split("-")[1]))

    next_num = 1
    changed = False
    parsed: list[ParsedRequirement] = []
    new_lines: list[str] = []
    for idx, line in enumerate(lines):
        m = _REQ_LINE_RE.match(line)
        if m and not line.lstrip().startswith("<!--"):
            req_id = m.group(1)
            parent_obj = m.group(2)
            text = m.group(3).strip()
            if not req_id:
                while next_num in used_nums:
                    next_num += 1
                req_id = f"REQ-{next_num:03d}"
                used_nums.add(next_num)
                parent_part = f"({parent_obj}) " if parent_obj else ""
                new_lines.append(f"- [{req_id}] {parent_part}{text}")
                changed = True
            else:
                new_lines.append(line)
            parsed.append(
                ParsedRequirement(req_id=req_id, parent_obj_id=parent_obj, text=text, line=idx)
            )
        else:
            new_lines.append(line)

    if changed:
        req_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return tuple(parsed)


def _scan_design_req_refs(workspace_root: Path) -> set[str]:
    refs: set[str] = set()
    docs_root = workspace_root / "docs"
    if not docs_root.exists():
        return refs
    for path in docs_root.rglob("*.md"):
        name_lower = path.name.lower()
        if "design" in name_lower or "adr" in name_lower or "architecture" in name_lower:
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            refs.update(_REQ_REF_RE.findall(content))
    return refs


def validate_project_requirements(
    workspace_root: Path,
    *,
    explain_target: str | None = None,
) -> ProjectValidationSummary:
    """Validate Description -> OBJ -> REQ alignment, drift, and design coverage."""
    desc_path = workspace_root / PROJECT_DESC_FILE
    obj_path = workspace_root / PROJECT_OBJ_FILE
    req_path = workspace_root / REQUIREMENTS_FILE

    desc_text = desc_path.read_text(encoding="utf-8") if desc_path.exists() else ""
    desc_tokens = _tokens(desc_text)
    objectives = _assign_and_parse_objectives(obj_path)
    requirements = _assign_and_parse_requirements(req_path)

    findings: list[DiagnosticFinding] = []
    if not desc_text.strip():
        findings.append(
            _make_finding(
                control_id="CTRL-REQ-001",
                rule_id="missing_project_description",
                stage="requirements",
                severity="error",
                gate_action="Block",
                message="ProjectDescription.md is missing or empty. Run @sdlc /init first.",
                file_path=PROJECT_DESC_FILE.as_posix(),
            )
        )

    obj_map = {o.obj_id: o for o in objectives}
    for obj in objectives:
        obj_tokens = _tokens(obj.text)
        if desc_tokens and obj_tokens and len(desc_tokens & obj_tokens) == 0:
            findings.append(
                _make_finding(
                    control_id="CTRL-REQ-002",
                    rule_id="objective_description_drift",
                    stage="requirements",
                    severity="warning",
                    gate_action="Warn",
                    message=(
                        f"{obj.obj_id} has low lexical overlap with ProjectDescription.md; "
                        "verify objective aligns with project scope."
                    ),
                    file_path=PROJECT_OBJ_FILE.as_posix(),
                    line=obj.line,
                )
            )

    for req in requirements:
        if not req.parent_obj_id or req.parent_obj_id not in obj_map:
            findings.append(
                _make_finding(
                    control_id="CTRL-REQ-003",
                    rule_id="orphan_requirement",
                    stage="requirements",
                    severity="error",
                    gate_action="Block",
                    message=(
                        f"{req.req_id} is not linked to a valid Objective ID "
                        f"(got {req.parent_obj_id or 'none'}). Expected format: "
                        f"- [{req.req_id}] (OBJ-001) ..."
                    ),
                    file_path=REQUIREMENTS_FILE.as_posix(),
                    line=req.line,
                    requirement_id=req.req_id,
                    remediation_hint="Add a valid (OBJ-xxx) parent ID from ProjectObjective.md.",
                )
            )

    snap_path = workspace_root / STATE_SNAPSHOT_FILE
    prev_objs: set[str] = set()
    prev_reqs: set[str] = set()
    if snap_path.exists():
        try:
            snap = json.loads(snap_path.read_text(encoding="utf-8"))
            prev_objs = set(snap.get("objectives", []))
            prev_reqs = set(snap.get("requirements", []))
        except (OSError, json.JSONDecodeError):
            pass

    curr_objs = {o.obj_id for o in objectives}
    curr_reqs = {r.req_id for r in requirements}
    added_objs = tuple(sorted(curr_objs - prev_objs)) if prev_objs else ()
    removed_objs = tuple(sorted(prev_objs - curr_objs)) if prev_objs else ()
    added_reqs = tuple(sorted(curr_reqs - prev_reqs)) if prev_reqs else ()
    removed_reqs = tuple(sorted(prev_reqs - curr_reqs)) if prev_reqs else ()

    if removed_reqs:
        findings.append(
            _make_finding(
                control_id="CTRL-REQ-004",
                rule_id="requirements_removed",
                stage="requirements",
                severity="warning",
                gate_action="Warn",
                message=(
                    f"Removed requirement(s) detected: {', '.join(removed_reqs)}. "
                    "Re-verify design, code, and tests for obsolete references."
                ),
                file_path=REQUIREMENTS_FILE.as_posix(),
            )
        )

    design_refs = _scan_design_req_refs(workspace_root)
    unaddressed_in_design: tuple[str, ...] = ()
    stale_in_design: tuple[str, ...] = ()
    if design_refs:
        unaddressed_in_design = tuple(sorted(curr_reqs - design_refs))
        stale_in_design = tuple(sorted(design_refs - curr_reqs))
        for missing_req in unaddressed_in_design:
            findings.append(
                _make_finding(
                    control_id="CTRL-DES-001",
                    rule_id="design_missing_requirement",
                    stage="design",
                    severity="warning",
                    gate_action="Warn",
                    message=f"Design docs do not yet address active requirement {missing_req}.",
                    file_path="docs/",
                    requirement_id=missing_req,
                )
            )
        for stale_req in stale_in_design:
            findings.append(
                _make_finding(
                    control_id="CTRL-DES-002",
                    rule_id="design_stale_requirement",
                    stage="design",
                    severity="warning",
                    gate_action="Warn",
                    message=f"Design docs still reference removed/unknown requirement {stale_req}.",
                    file_path="docs/",
                    requirement_id=stale_req,
                )
            )

    (workspace_root / SDLC_META_DIR).mkdir(parents=True, exist_ok=True)
    snap_path.write_text(
        json.dumps(
            {
                "updated_at": datetime.now(tz=UTC).isoformat(),
                "objectives": sorted(curr_objs),
                "requirements": sorted(curr_reqs),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    explanation: str | None = None
    if explain_target and explain_target.strip():
        target = explain_target.strip()
        upper = target.upper()
        if upper in obj_map:
            obj = obj_map[upper]
            children = [r.req_id for r in requirements if r.parent_obj_id == obj.obj_id]
            explanation = (
                f"**{obj.obj_id}** (ProjectObjective.md line {obj.line + 1}): {obj.text}\n"
                f"- Linked Requirements ({len(children)}): "
                f"{', '.join(children) if children else 'None yet'}"
            )
        elif any(r.req_id == upper for r in requirements):
            req = next(r for r in requirements if r.req_id == upper)
            parent = obj_map.get(req.parent_obj_id or "")
            parent_label = f"{parent.obj_id} — {parent.text}" if parent else "MISSING"
            in_design = req.req_id in design_refs
            explanation = (
                f"**{req.req_id}** (Requirements.md line {req.line + 1}): {req.text}\n"
                f"- Parent Objective: {parent_label}\n"
                f"- Addressed in Design Docs: {'YES' if in_design else 'Not yet'}"
            )
        elif "description" in target.lower():
            explanation = f"**ProjectDescription.md**\n\n{desc_text.strip()[:800]}"
        elif "objective" in target.lower():
            lines = [f"- **{o.obj_id}**: {o.text}" for o in objectives]
            explanation = "**ProjectObjective.md**\n" + ("\n".join(lines) or "No objectives yet.")
        else:
            lines = [
                f"- **{r.req_id}** ({r.parent_obj_id or 'NO-OBJ'}): {r.text}"
                for r in requirements
            ]
            explanation = "**Requirements.md**\n" + ("\n".join(lines) or "No requirements yet.")

    return ProjectValidationSummary(
        objectives=objectives,
        requirements=requirements,
        added_objectives=added_objs,
        removed_objectives=removed_objs,
        added_requirements=added_reqs,
        removed_requirements=removed_reqs,
        unaddressed_in_design=unaddressed_in_design,
        stale_in_design=stale_in_design,
        findings=tuple(findings),
        explanation=explanation,
    )
