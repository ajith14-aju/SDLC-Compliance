"""Policy abstraction. @req REQ-006"""

from typing import Literal, Protocol

from app.catalog.control_models import Control
from app.scanners.normalize import Finding

Decision = Literal["block", "warn", "info"]


class Policy(Protocol):
    """Gate policy contract shared by deterministic policy adapters."""

    def decide(self, finding: Finding, control: Control) -> Decision:
        """Return a deterministic gate action."""
