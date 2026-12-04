"""Jenkins connector composition stub; no Jenkins SDK is imported. @req REQ-006"""

from app.connectors.base import ConnectorSet, connector_stub


class JenkinsConnectorStub:
    """Expose vendor-neutral CI and tracking slots until a Jenkins adapter is configured."""

    def __init__(self) -> None:
        self._connectors: ConnectorSet = connector_stub("jenkins")

    @property
    def connectors(self) -> ConnectorSet:
        """Return the typed connector bundle with explicit unsupported operations."""
        return self._connectors
