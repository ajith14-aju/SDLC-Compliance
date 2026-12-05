"""Contract tests (Schemathesis + OpenAPI 3.1 + /v1). @req REQ-014 @req REQ-017"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest
import schemathesis
from app.api.v1 import DefaultEngineApiService, SlidingWindowRateLimiter
from app.api.v1.openapi import DEFAULT_OPENAPI_PATH, build_openapi_document
from app.main import create_app
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, settings
from requests.structures import CaseInsensitiveDict

_AUTH_DEV = {"Authorization": "Bearer sdlc-dev-token"}
_AUTH_REVIEWER = {"Authorization": "Bearer sdlc-reviewer-token"}
_AUTH_MTLS = {
    "X-Client-Cert-Verified": "true",
    "X-Client-Cert-Issuer": "mtls:sdlc-ca",
    "X-Client-Cert-Subject": "ci-runner-01",
}


def test_openapi_31_contract_is_exported_and_current() -> None:
    """Ensure docs/openapi.json exists, uses OpenAPI 3.1.0, and matches the FastAPI app."""
    assert DEFAULT_OPENAPI_PATH.is_file(), "docs/openapi.json must be generated"
    exported = json.loads(DEFAULT_OPENAPI_PATH.read_text(encoding="utf-8"))
    live = build_openapi_document()
    assert exported["openapi"] == "3.1.0"
    assert exported == live
    schemes = exported["components"]["securitySchemes"]
    assert "BearerAuth" in schemes
    assert "MutualTLS" in schemes
    assert schemes["MutualTLS"]["type"] == "mutualTLS"


def test_v1_auth_token_mtls_and_problem_json() -> None:
    """Verify Bearer token, mTLS headers, and RFC 9457 problem+json on 401."""
    client = TestClient(create_app())

    unauth = client.get("/v1/principals/me")
    assert unauth.status_code == 401
    assert unauth.headers["content-type"].startswith("application/problem+json")
    problem = unauth.json()
    assert problem["status"] == 401
    assert problem["code"] == "AUTH_REQUIRED"

    token_resp = client.get("/v1/principals/me", headers=_AUTH_DEV)
    assert token_resp.status_code == 200
    assert token_resp.json()["auth_method"] == "token"
    assert token_resp.json()["principal_id"] == "oidc:local-dev#dev-001"

    mtls_resp = client.get("/v1/principals/me", headers=_AUTH_MTLS)
    assert mtls_resp.status_code == 200
    assert mtls_resp.json()["auth_method"] == "mtls"
    assert mtls_resp.json()["principal_id"] == "mtls:sdlc-ca#ci-runner-01"


def test_v1_analysis_gates_findings_and_mode_authority() -> None:
    """Verify diagnostics findings, mode/authority fields, pagination, and feedback."""
    client = TestClient(create_app())

    caps = client.get("/v1/capabilities")
    assert caps.status_code == 200
    caps_data = caps.json()
    assert caps_data["mode"] == "local"
    assert caps_data["authority"] == "advisory"
    assert len(caps_data["available_councils"]) >= 1
    assert caps_data["catalog_version"]

    # Fast single-file analysis
    sample_code = '# @req REQ-004\npassword = "super_secret_test_value_123"\n'
    file_resp = client.post(
        "/v1/analysis/file",
        headers=_AUTH_DEV,
        json={"file_path": "src/example.py", "content": sample_code},
    )
    assert file_resp.status_code == 200
    file_data = file_resp.json()
    assert file_data["mode"] == "local"
    assert file_data["authority"] == "advisory"
    assert file_data["diagnostics_count"] >= 1
    finding = file_data["findings"][0]
    assert finding["range"]["start"]["line"] == 1
    assert finding["evidence_ref"].startswith("sha256:")

    # Findings list with filters & pagination
    list_resp = client.get("/v1/findings?stage=security&limit=1&offset=0", headers=_AUTH_DEV)
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["mode"] == "local"
    assert list_data["authority"] == "advisory"
    assert len(list_data["items"]) == 1
    assert list_data["page"]["limit"] == 1

    # Feedback on finding
    fb_resp = client.post(
        f"/v1/findings/{finding['id']}/feedback",
        headers=_AUTH_DEV,
        json={"feedback": "false_positive", "reason": "Synthetic test fixture."},
    )
    assert fb_resp.status_code == 200
    assert fb_resp.json()["feedback"] == "false_positive"

    # Gate status
    gate_resp = client.get("/v1/gates/main", headers=_AUTH_DEV)
    assert gate_resp.status_code == 200
    gate_data = gate_resp.json()
    assert gate_data["mode"] == "local"
    assert gate_data["authority"] == "advisory"
    assert gate_data["decision"] in {"Block", "Warn", "Info"}


def test_v1_workspace_sse_stream() -> None:
    """Verify async workspace job creation and SSE council progress stream."""
    client = TestClient(create_app())
    job_resp = client.post(
        "/v1/analysis/workspace",
        headers=_AUTH_DEV,
        json={"ref": "HEAD", "councils": ["requirements", "security"]},
    )
    assert job_resp.status_code == 202
    job = job_resp.json()
    assert job["mode"] == "local"
    assert job["authority"] == "advisory"

    with client.stream("GET", job["events_url"], headers=_AUTH_DEV) as sse:
        assert sse.status_code == 200
        assert sse.headers["content-type"].startswith("text/event-stream")
        body = "".join(sse.iter_text())
    assert "event: job.started" in body
    assert "event: council.progress" in body
    assert "event: job.completed" in body


def test_v1_requirements_traceability_exceptions_evidence_reports_notifications_egress() -> None:
    """Verify remaining /v1 governance endpoints end-to-end."""
    client = TestClient(create_app())

    # Requirements & analysis & traceability
    reqs = client.get("/v1/requirements?limit=5&offset=0", headers=_AUTH_DEV)
    assert reqs.status_code == 200
    first_id = reqs.json()["items"][0]["id"]

    req_detail = client.get(f"/v1/requirements/{first_id}", headers=_AUTH_DEV)
    assert req_detail.status_code == 200

    req_analyze = client.post(
        f"/v1/requirements/{first_id}/analyze",
        headers=_AUTH_DEV,
        json={"requirement_text": "The API must be fast and easy to use."},
    )
    assert req_analyze.status_code == 200
    assert req_analyze.json()["mode"] == "local"
    assert req_analyze.json()["authority"] == "advisory"
    assert len(req_analyze.json()["findings"]) >= 1

    trace = client.get(f"/v1/traceability/{first_id}", headers=_AUTH_DEV)
    assert trace.status_code == 200
    assert trace.json()["req_id"] == first_id

    # Exceptions (separation of duty)
    expires = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    exc_create = client.post(
        "/v1/exceptions",
        headers=_AUTH_DEV,
        json={"control_id": "CTRL-SEC-001", "reason": "Temporary migration", "expires_at": expires},
    )
    assert exc_create.status_code == 201
    exc_id = exc_create.json()["request_id"]

    self_approve = client.post(
        f"/v1/exceptions/{exc_id}/approve",
        headers=_AUTH_DEV,
        json={"note": "self-approve attempt"},
    )
    assert self_approve.status_code == 403
    assert self_approve.headers["content-type"].startswith("application/problem+json")

    peer_approve = client.post(
        f"/v1/exceptions/{exc_id}/approve",
        headers=_AUTH_REVIEWER,
        json={"note": "peer approved"},
    )
    assert peer_approve.status_code == 200
    assert peer_approve.json()["status"] == "approved"

    exc_list = client.get("/v1/exceptions?limit=10&offset=0", headers=_AUTH_DEV)
    assert exc_list.status_code == 200
    assert exc_list.json()["page"]["total"] >= 1

    # Go/No-Go report
    report = client.get("/v1/reports/go-no-go/v1.0.0", headers=_AUTH_DEV)
    assert report.status_code == 200
    assert report.json()["mode"] == "local"
    assert report.json()["authority"] == "advisory"
    assert report.json()["signature"]

    # Evidence bundle create & verify
    bundle = client.post(
        "/v1/evidence/bundle",
        headers=_AUTH_DEV,
        json={"engagement_id": "eng-001", "release": "v1.0.0"},
    )
    assert bundle.status_code == 201
    bundle_id = bundle.json()["bundle_id"]

    verify = client.get(f"/v1/evidence/bundle/{bundle_id}/verify", headers=_AUTH_DEV)
    assert verify.status_code == 200
    assert verify.json()["valid"] is True

    # Roles, notifications, egress policy
    roles = client.get("/v1/roles", headers=_AUTH_DEV)
    assert roles.status_code == 200
    assert len(roles.json()["roles"]) >= 1

    notifs = client.get("/v1/notifications?limit=10&offset=0", headers=_AUTH_DEV)
    assert notifs.status_code == 200
    notif_id = notifs.json()["items"][0]["id"]
    ack = client.post(f"/v1/notifications/{notif_id}/ack", headers=_AUTH_DEV)
    assert ack.status_code == 200
    assert ack.json()["acknowledged"] is True

    egress = client.get("/v1/egress/policy", headers=_AUTH_DEV)
    assert egress.status_code == 200
    assert egress.json()["read_only"] is True


def test_v1_idempotency_request_id_and_rate_limiting() -> None:
    """Verify Request-ID idempotency replay/conflict and 429 rate limiting."""
    limiter = SlidingWindowRateLimiter(max_requests=4, window_seconds=60.0)
    client = TestClient(create_app(v1_rate_limiter=limiter))

    headers = {**_AUTH_DEV, "Request-ID": "idem-req-001"}
    body_a = {"engagement_id": "eng-idem", "release": "v1.0.0"}
    body_b = {"engagement_id": "eng-different", "release": "v1.0.0"}

    r1 = client.post("/v1/evidence/bundle", headers=headers, json=body_a)
    assert r1.status_code == 201
    assert r1.headers["X-Idempotent-Replay"] == "false"

    r2 = client.post("/v1/evidence/bundle", headers=headers, json=body_a)
    assert r2.status_code == 201
    assert r2.headers["X-Idempotent-Replay"] == "true"
    assert r2.json()["bundle_id"] == r1.json()["bundle_id"]

    r3 = client.post("/v1/evidence/bundle", headers=headers, json=body_b)
    assert r3.status_code == 409
    assert r3.headers["content-type"].startswith("application/problem+json")
    assert r3.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # 4th request allowed, 5th hits 429
    r4 = client.get("/v1/health", headers=_AUTH_DEV)
    assert r4.status_code == 200
    r5 = client.get("/v1/health", headers=_AUTH_DEV)
    assert r5.status_code == 429
    assert r5.headers["content-type"].startswith("application/problem+json")
    assert int(r5.headers["Retry-After"]) >= 1


# Schemathesis contract fuzzing against the live FastAPI ASGI OpenAPI 3.1 schema
_contract_app = create_app(
    v1_service=DefaultEngineApiService(
        now_provider=lambda: datetime(1, 1, 1, tzinfo=UTC),
    ),
    v1_rate_limiter=SlidingWindowRateLimiter(max_requests=100_000, window_seconds=60.0),
)
# Schemathesis starts lifespan during collection, before pytest sets PYTEST_CURRENT_TEST.
with patch.dict(os.environ, {"SDLC_DISABLE_LLM": "1"}):
    _schema = schemathesis.openapi.from_asgi("/openapi.json", _contract_app)


@_schema.auth()
class _DevTokenAuth:
    def get(self, case: schemathesis.Case[Any], context: schemathesis.AuthContext) -> str:
        del case, context
        return "sdlc-dev-token"

    def set(
        self, case: schemathesis.Case[Any], data: str, context: schemathesis.AuthContext
    ) -> None:
        del context
        headers = CaseInsensitiveDict(case.headers or {})
        headers["Authorization"] = f"Bearer {data}"
        case.headers = headers


@_schema.parametrize()
@settings(
    max_examples=5,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)
def test_schemathesis_contract(case: schemathesis.Case[Any]) -> None:
    """Validate every OpenAPI 3.1 operation against generated inputs and response schemas."""
    if case.path == "/v1/analysis/workspace/{job_id}/events":
        pytest.skip("SSE streaming endpoint tested explicitly in test_v1_workspace_sse_stream")
    response = case.call()
    assert response.status_code < 500
    if (
        case.path == "/v1/egress/prepare"
        and response.status_code == 422
        and "INVALID_EGRESS_PAYLOAD" in response.text
    ):
        # RFC 8785 canonicalization intentionally rejects floats >= 2^53.
        return
    case.validate_response(response)
