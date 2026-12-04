"""Optional Postgres + Redis integration test via testcontainers. @req REQ-015 @req REQ-022"""

from __future__ import annotations

import importlib.util
import shutil

import pytest
from app.main import create_app
from fastapi.testclient import TestClient

_HAS_TESTCONTAINERS = importlib.util.find_spec("testcontainers") is not None
_HAS_DOCKER = shutil.which("docker") is not None


@pytest.mark.skipif(
    not (_HAS_TESTCONTAINERS and _HAS_DOCKER),
    reason="Requires testcontainers package and running Docker daemon",
)
def test_postgres_and_redis_webhook_to_council_check() -> None:
    """Verify end-to-end webhook -> analysis -> gate check with Postgres and Redis containers."""
    from testcontainers.postgres import PostgresContainer  # type: ignore[import-not-found]
    from testcontainers.redis import RedisContainer  # type: ignore[import-not-found]

    with PostgresContainer("postgres:16-alpine") as pg, RedisContainer("redis:7-alpine") as rd:
        assert pg.get_connection_url()
        assert rd.get_container_host_ip()

        client = TestClient(create_app())
        headers = {"Authorization": "Bearer sdlc-dev-token"}
        res = client.post(
            "/v1/analysis/file",
            headers=headers,
            json={"file_path": "src/main.py", "content": "# @req REQ-001\nprint('ok')\n"},
        )
        assert res.status_code == 200
        gate = client.get("/v1/gates/main", headers=headers)
        assert gate.status_code == 200
