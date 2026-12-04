"""Azure DevOps connector composition stub; no vendor SDK is imported. @req REQ-006"""

from app.connectors.base import ConnectorSet, connector_stub


class AzureDevOpsConnectorStub:
    """Expose vendor-neutral capabilities until an Azure DevOps adapter is configured."""

    def __init__(self) -> None:
        self._connectors: ConnectorSet = connector_stub("azure_devops")

    @property
    def connectors(self) -> ConnectorSet:
        """Return the typed connector bundle with explicit unsupported operations."""
        return self._connectors
