"""Bounded local workspace source collector for full-codebase governance scans. @req REQ-014"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "out",
        "coverage",
        ".tox",
        ".next",
        ".turbo",
        "target",
        ".idea",
        ".vscode-test",
    }
)

_IGNORED_FILENAMES: frozenset[str] = frozenset(
    {
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
    }
)

_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".json",
        ".yml",
        ".yaml",
        ".toml",
        ".env",
        ".sh",
        ".ps1",
        ".tf",
        ".sql",
        ".go",
        ".rs",
        ".java",
        ".cs",
        ".rb",
        ".php",
    }
)


@dataclass(frozen=True)
class CollectedSourceFile:
    """One bounded source file read from disk for deterministic governance checks."""

    relative_path: str
    content: str


@dataclass(frozen=True)
class WorkspaceCollectionResult:
    """Result of walking the target codebase root with safety caps."""

    root: Path
    files: tuple[CollectedSourceFile, ...]
    truncated: bool


def _resolve_scan_targets(
    workspace_root: Path,
    include_paths: Sequence[str],
    *,
    allow_external_local_roots: bool,
) -> tuple[Path, list[Path]]:
    resolved_root = workspace_root.resolve()
    if not include_paths:
        return resolved_root, [resolved_root]

    targets: list[Path] = []
    effective_root = resolved_root
    for raw in include_paths:
        cleaned = raw.strip()
        if not cleaned:
            continue
        candidate_raw = Path(cleaned)
        if ".." in candidate_raw.parts:
            continue
        if candidate_raw.is_absolute():
            candidate = candidate_raw.resolve()
            if candidate.is_relative_to(resolved_root):
                if candidate.exists():
                    targets.append(candidate)
            elif allow_external_local_roots and candidate.exists():
                if candidate.is_dir() and not targets:
                    effective_root = candidate
                targets.append(candidate)
        else:
            candidate = (resolved_root / candidate_raw).resolve()
            if candidate.is_relative_to(resolved_root) and candidate.exists():
                targets.append(candidate)

    if not targets:
        return resolved_root, [resolved_root]
    return effective_root, targets


def collect_workspace_files(
    workspace_root: Path,
    include_paths: Sequence[str] = (),
    *,
    allow_external_local_roots: bool = False,
    max_files: int = 300,
    max_file_bytes: int = 200_000,
) -> WorkspaceCollectionResult:
    """Collect eligible UTF-8 source files under the workspace root up to bounded limits."""
    effective_root, targets = _resolve_scan_targets(
        workspace_root,
        include_paths,
        allow_external_local_roots=allow_external_local_roots,
    )
    collected: list[CollectedSourceFile] = []
    seen: set[Path] = set()
    truncated = False

    def _maybe_add(file_path: Path) -> bool:
        nonlocal truncated
        if len(collected) >= max_files:
            truncated = True
            return False
        resolved = file_path.resolve()
        if resolved in seen:
            return True
        if resolved.name in _IGNORED_FILENAMES:
            return True
        if resolved.suffix.lower() not in _SOURCE_EXTENSIONS:
            return True
        try:
            stat = resolved.stat()
            if stat.st_size > max_file_bytes:
                return True
            raw_bytes = resolved.read_bytes()
        except OSError:
            return True
        if b"\x00" in raw_bytes[:1024]:
            return True
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return True
        seen.add(resolved)
        try:
            rel = resolved.relative_to(effective_root).as_posix()
        except ValueError:
            rel = resolved.name
        collected.append(CollectedSourceFile(relative_path=rel, content=text))
        return True

    for target in targets:
        if target.is_file():
            if not _maybe_add(target):
                break
            continue
        if not target.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
            for filename in sorted(filenames):
                if not _maybe_add(Path(dirpath) / filename):
                    break
            if truncated:
                break
        if truncated:
            break

    return WorkspaceCollectionResult(
        root=effective_root,
        files=tuple(collected),
        truncated=truncated,
    )
