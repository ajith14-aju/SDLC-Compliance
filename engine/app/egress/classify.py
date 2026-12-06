"""Fail-closed repository and slice classification before model egress. @req REQ-023"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from importlib import import_module
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

RepositoryLabel = Literal["public", "internal", "sensitive", "unsure"]
DataClassification = RepositoryLabel
SENSITIVE_PATH = re.compile(
    r"(^|[/\\])(?:\.env(?:\.[^/\\]+)?|secrets?(?:[/\\.]|$)|credentials?(?:[/\\.]|$)|"
    r"private[_-]?keys?(?:[/\\.]|$)|id_rsa(?:\.[^/\\]+)?|"
    r".*(?:secret|credential|token|password|private[_-]?key).*)$",
    re.IGNORECASE,
)


class ClassifierUnavailable(RuntimeError):
    """Raised when a configured local classifier cannot produce a trustworthy result."""


@dataclass(frozen=True, slots=True)
class DetectionSpan:
    """A local-only sensitive span; values are never serialized to audit events."""

    start: int
    end: int
    category: str


class TextDetector(Protocol):
    """Local content scanner returning offsets without retaining source text."""

    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        """Return sensitive spans from one in-memory text slice."""


class ClassificationDecision(BaseModel):
    """Risk result and non-content reasons used for provider routing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    classification: DataClassification
    repository_label: RepositoryLabel
    reasons: tuple[str, ...] = Field(min_length=1)

    @property
    def must_stay_private(self) -> bool:
        """Whether the slice must use a local/private model."""
        return self.classification in ("sensitive", "unsure")


class GitleaksTextDetector:
    """Run gitleaks against stdin without creating a source or report file."""

    def __init__(self, executable: str | None = None, timeout_seconds: float = 10.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("gitleaks timeout must be positive")
        self._executable = executable or os.environ.get("GITLEAKS_BIN", "gitleaks")
        self._timeout_seconds = timeout_seconds

    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        """Run the local gitleaks binary and return only matched spans."""
        try:
            result = subprocess.run(
                [
                    self._executable,
                    "stdin",
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                    "--exit-code",
                    "0",
                ],
                input=text,
                check=False,
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as error:
            raise ClassifierUnavailable("gitleaks could not complete its local scan") from error
        if result.returncode != 0:
            raise ClassifierUnavailable("gitleaks returned an unsuccessful scan status")
        try:
            report: object = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise ClassifierUnavailable("gitleaks returned malformed JSON") from error
        if isinstance(report, dict):
            leaks = report.get("leaks", report.get("Leaks", []))
        else:
            leaks = report
        if not isinstance(leaks, list):
            raise ClassifierUnavailable("gitleaks returned an unsupported report shape")
        detections: list[DetectionSpan] = []
        for leak in leaks:
            if not isinstance(leak, dict):
                raise ClassifierUnavailable("gitleaks returned a malformed finding")
            secret = leak.get("Secret", leak.get("secret"))
            if not isinstance(secret, str) or not secret:
                continue
            cursor = 0
            while (start := text.find(secret, cursor)) >= 0:
                end = start + len(secret)
                detections.append(DetectionSpan(start, end, "secret"))
                cursor = end
        return tuple(detections)


class PresidioTextDetector:
    """Use a locally installed Presidio analyzer without sending text to a service."""

    def __init__(self) -> None:
        self._analyzer: object | None = None

    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        """Analyze a slice in process and return entity offsets only."""
        if self._analyzer is None:
            try:
                module = import_module("presidio_analyzer")
                analyzer_type = module.AnalyzerEngine
                self._analyzer = analyzer_type()
            except (ImportError, AttributeError, OSError, RuntimeError) as error:
                raise ClassifierUnavailable("Presidio analyzer is unavailable locally") from error
        analyze = getattr(self._analyzer, "analyze", None)
        if not callable(analyze):
            raise ClassifierUnavailable("Presidio analyzer has no analyze operation")
        try:
            results = analyze(text=text, language="en")
        except (OSError, RuntimeError, ValueError) as error:
            raise ClassifierUnavailable("Presidio could not classify the local slice") from error
        detections: list[DetectionSpan] = []
        for result in results:
            start = getattr(result, "start", None)
            end = getattr(result, "end", None)
            category = getattr(result, "entity_type", None)
            if (
                isinstance(start, int)
                and isinstance(end, int)
                and isinstance(category, str)
                and 0 <= start < end <= len(text)
            ):
                detections.append(DetectionSpan(start, end, f"pii:{category.casefold()}"))
        return tuple(detections)


class DataClassifier:
    """Combine repository label, sensitive path rules, gitleaks, and Presidio."""

    def __init__(
        self,
        secret_detector: TextDetector | None = None,
        pii_detector: TextDetector | None = None,
    ) -> None:
        self._secret_detector = secret_detector or GitleaksTextDetector()
        self._pii_detector = pii_detector or PresidioTextDetector()

    def classify(
        self,
        text: str,
        *,
        repository_label: RepositoryLabel = "unsure",
        paths: tuple[str, ...] = (),
    ) -> ClassificationDecision:
        """Classify a repository slice; scanner uncertainty is never treated as public."""
        reasons: list[str] = []
        if repository_label == "sensitive":
            reasons.append("repository_label_sensitive")
        elif repository_label == "unsure":
            reasons.append("repository_label_unsure")
        elif repository_label == "internal":
            reasons.append("repository_label_internal")
        else:
            reasons.append("repository_label_public")
        if any(SENSITIVE_PATH.search(path.replace("\\", "/")) for path in paths):
            reasons.append("sensitive_path")

        scan_failed = False
        try:
            secret_spans = self._secret_detector.scan(text)
        except ClassifierUnavailable:
            secret_spans = ()
            scan_failed = True
            reasons.append("gitleaks_unavailable")
        if secret_spans:
            reasons.append("gitleaks_secret_detected")
        try:
            pii_spans = self._pii_detector.scan(text)
        except ClassifierUnavailable:
            pii_spans = ()
            scan_failed = True
            reasons.append("presidio_unavailable")
        if pii_spans:
            reasons.append("presidio_pii_detected")

        if repository_label == "sensitive" or any(
            SENSITIVE_PATH.search(path.replace("\\", "/")) for path in paths
        ):
            classification: DataClassification = "sensitive"
        elif scan_failed:
            classification = "unsure"
        elif secret_spans or pii_spans:
            classification = "sensitive"
        elif repository_label == "unsure":
            classification = "unsure"
        else:
            classification = repository_label
        return ClassificationDecision(
            classification=classification,
            repository_label=repository_label,
            reasons=tuple(dict.fromkeys(reasons)),
        )


def is_sensitive_path(path: str) -> bool:
    """Return whether a normalized repository path matches the conservative path rules."""
    return SENSITIVE_PATH.search(path.replace("\\", "/")) is not None
