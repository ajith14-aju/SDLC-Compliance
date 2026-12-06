"""Workspace SSE summaries use the injected governed LLM gateway. @req REQ-012"""

from __future__ import annotations

from typing import cast

from app.api.v1.models import CouncilProgressEvent
from app.councils.contracts import AgentPrompt
from app.llm import LLMGateway, ProviderError, get_model_name
from app.llm.gateway import ModelRouteIdentity
from app.main import create_app
from fastapi.testclient import TestClient
from pydantic import BaseModel

_AUTH_DEV = {"Authorization": "Bearer sdlc-dev-token"}


class StubGateway:
    """Capture structured gateway calls without contacting a model provider."""

    def __init__(self, *, failure: Exception | None = None) -> None:
        self.calls: list[tuple[AgentPrompt, type[BaseModel]]] = []
        self.failure = failure

    def configured_routes_for(self, agent_id: str) -> tuple[ModelRouteIdentity, ...]:
        return (
            ModelRouteIdentity(
                provider_id="ollama",
                model="qwen3.5:4b" if agent_id != "triage" else "phi4-mini",
                privacy_tier="local",
            ),
        )

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        egress_context: object | None = None,
    ) -> object:
        del egress_context
        self.calls.append((prompt, output_schema))
        if self.failure is not None:
            raise self.failure
        return output_schema.model_validate({"summary": f"{prompt.agent_id} summary"})


def _read_council_events(client: TestClient) -> list[CouncilProgressEvent]:
    job_response = client.post(
        "/v1/analysis/workspace",
        headers=_AUTH_DEV,
        json={"ref": "HEAD", "councils": ["requirements", "security"]},
    )
    assert job_response.status_code == 202
    response = client.get(job_response.json()["events_url"], headers=_AUTH_DEV)
    assert response.status_code == 200
    events: list[CouncilProgressEvent] = []
    for block in response.text.split("\n\n"):
        if not block.startswith("event: council.progress\n"):
            continue
        data_line = next(line for line in block.splitlines() if line.startswith("data: "))
        events.append(CouncilProgressEvent.model_validate_json(data_line.removeprefix("data: ")))
    return events


def test_workspace_stream_uses_injected_gateway_and_agent_profiles() -> None:
    gateway = StubGateway()
    application = create_app(llm_gateway=cast(LLMGateway, gateway))

    with TestClient(application) as client:
        events = _read_council_events(client)

    assert [prompt.agent_id for prompt, _ in gateway.calls] == ["analyzer", "triage"]
    assert [prompt.model for prompt, _ in gateway.calls] == [
        get_model_name("reasoning"),
        get_model_name("fast"),
    ]
    assert all(schema.__name__ == "_CouncilSummaryOutput" for _, schema in gateway.calls)
    assert [event.council for event in events] == ["requirements", "security"]
    assert "[advisory][analyzer] analyzer summary" in events[0].message
    assert "[advisory][triage] triage summary" in events[1].message
    assert all(event.authority == "advisory" for event in events)
    assert all("not the gate" in event.message for event in events)


def test_workspace_stream_surfaces_known_gateway_failure_without_raw_error() -> None:
    gateway = StubGateway(failure=ProviderError("provider internals"))
    application = create_app(llm_gateway=cast(LLMGateway, gateway))

    with TestClient(application) as client:
        events = _read_council_events(client)

    assert len(events) == 2
    assert "LLM summary unavailable (ProviderError)" in events[0].message
    assert "provider internals" not in events[0].message
    assert all("deterministic checks" in event.message for event in events)
