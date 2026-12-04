"""Walking-skeleton health test. @req REQ-022"""

from app.main import app
from fastapi.testclient import TestClient


def test_health_endpoint() -> None:
    """The skeleton responds offline."""
    client = TestClient(app)
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
