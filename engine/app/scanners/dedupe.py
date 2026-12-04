"""Reusable fingerprint grouping for scanner findings. @req REQ-004"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol


class Fingerprinted(Protocol):
    """Value with a stable fingerprint suitable for grouping."""

    fingerprint: str


def group_by_fingerprint[FindingT: Fingerprinted](
    findings: Sequence[FindingT],
) -> tuple[tuple[FindingT, ...], ...]:
    """Group findings by stable fingerprint, preserving input order within each group."""
    grouped: dict[str, list[FindingT]] = {}
    for finding in findings:
        grouped.setdefault(finding.fingerprint, []).append(finding)
    return tuple(tuple(group) for group in grouped.values())
