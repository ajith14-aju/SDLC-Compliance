"""GitLab connector composition stub; no GitLab SDK is imported. @req REQ-006"""

from app.connectors.base import ConnectorSet, connector_stub


class GitLabConnectorStub:
    """Expose vendor-neutral GitLab capability slots until an adapter is configured."""

    def __init__(self) -> None:
        self._connectors: ConnectorSet = connector_stub("gitlab")

    @property
    def connectors(self) -> ConnectorSet:
        """Return the typed connector bundle with explicit unsupported operations."""
        return self._connectors
