"""Model A in-process report cache invalidated by project data changes. @req REQ-012"""

from __future__ import annotations

from threading import RLock

from app.json_types import JsonValue


class ModelAReportCache:
    """Cache Model A reports only while the project content digest is unchanged."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._project_digests: dict[str, str] = {}
        self._entries: dict[tuple[str, str, str], JsonValue] = {}

    def get(
        self,
        project_id: str,
        project_digest: str,
        report_key: str,
    ) -> JsonValue | None:
        """Return a report only if its cached project digest still matches."""
        self._validate_keys(project_id, project_digest, report_key)
        with self._lock:
            self._invalidate_changed_project(project_id, project_digest)
            return self._entries.get((project_id, project_digest, report_key))

    def put(
        self,
        project_id: str,
        project_digest: str,
        report_key: str,
        report: JsonValue,
    ) -> None:
        """Store an in-memory report and discard older project generations."""
        self._validate_keys(project_id, project_digest, report_key)
        with self._lock:
            self._invalidate_changed_project(project_id, project_digest)
            self._entries[(project_id, project_digest, report_key)] = report

    def invalidate(self, project_id: str) -> None:
        """Remove every report for one project after any data-change signal."""
        if not project_id.strip():
            raise ValueError("project ID must be non-empty")
        with self._lock:
            self._project_digests.pop(project_id, None)
            self._entries = {
                key: value for key, value in self._entries.items() if key[0] != project_id
            }

    def _invalidate_changed_project(self, project_id: str, project_digest: str) -> None:
        prior_digest = self._project_digests.get(project_id)
        if prior_digest is not None and prior_digest != project_digest:
            self._entries = {
                key: value for key, value in self._entries.items() if key[0] != project_id
            }
        self._project_digests[project_id] = project_digest

    @staticmethod
    def _validate_keys(project_id: str, project_digest: str, report_key: str) -> None:
        if any(not value.strip() for value in (project_id, project_digest, report_key)):
            raise ValueError("project ID, digest, and report key must be non-empty")
