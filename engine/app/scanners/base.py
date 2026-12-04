"""Scanner abstraction and SARIF result contract. @req REQ-004"""

from pathlib import Path
from typing import Protocol


class Scanner(Protocol):
    """Run a deterministic scanner against a Git revision range."""

    def scan(self, repository: Path, base: str, head: str) -> dict[str, object]:
        """Return parsed SARIF without exposing scanner output to the console."""
