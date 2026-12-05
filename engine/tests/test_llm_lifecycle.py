"""Startup lifecycle tests for the optional local model gateway. @req REQ-012"""

from __future__ import annotations

import urllib.error
from collections.abc import Mapping
from typing import cast

import app.main as app_main
import pytest
from app.egress.gate import EgressGate
from app.egress.redact import Redactor
from app.llm import AgentModelAssignment, LLMGateway, LLMProvider, ModelProfile, get_model_name
from app.llm.factory import ensure_ollama_running
from app.llm.gateway import ModelRouteIdentity
from app.main import create_app
from fastapi.testclient import TestClient


class StubGateway:
    """Local-only gateway stub for app lifespan dependency-binding tests."""

    def configured_routes_for(self, agent_id: str) -> tuple[ModelRouteIdentity, ...]:
        del agent_id
        return (
            ModelRouteIdentity(
                provider_id="ollama",
                model="qwen3.5:4b",
                privacy_tier="local",
            ),
        )


def test_lifespan_auto_initializes_and_binds_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SDLC_DISABLE_LLM", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)

    gateway = cast(LLMGateway, StubGateway())
    providers: Mapping[str, LLMProvider] = {}
    assignments = {
        "judge": AgentModelAssignment(
            agent_id="judge",
            primary_provider_id="ollama",
            primary_model="configured/default",
            local_provider_id="fallback",
            local_model="private/fallback",
        )
    }
    egress_gate = cast(EgressGate, object())
    redactor = cast(Redactor, object())
    builder_calls: list[
        tuple[
            Mapping[str, LLMProvider],
            Mapping[str, AgentModelAssignment],
            EgressGate,
            Redactor,
        ]
    ] = []
    ollama_checks: list[bool] = []

    def build_gateway(
        providers: Mapping[str, LLMProvider],
        assignments: Mapping[str, AgentModelAssignment],
        egress_gate: EgressGate,
        redactor: Redactor,
    ) -> LLMGateway:
        builder_calls.append((providers, assignments, egress_gate, redactor))
        return gateway

    monkeypatch.setattr(app_main, "create_llm_gateway", build_gateway)
    monkeypatch.setattr(app_main, "ensure_ollama_running", lambda: ollama_checks.append(True))
    application = create_app(
        llm_providers=providers,
        llm_assignments=assignments,
        llm_egress_gate=egress_gate,
        llm_redactor=redactor,
    )

    with TestClient(application):
        assert application.state.llm_gateway is gateway
        assert application.state.independent_judge.model_ids == frozenset({"ollama/qwen3.5:4b"})
        assert application.state.hybrid_council_factory.keywords["llm_gateway"] is gateway

    assert builder_calls == [(providers, assignments, egress_gate, redactor)]
    assert ollama_checks == [True]


def test_lifespan_auto_initializes_from_zero_config_local_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SDLC_DISABLE_LLM", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    ollama_checks: list[bool] = []
    monkeypatch.setattr(app_main, "ensure_ollama_running", lambda: ollama_checks.append(True))
    application = create_app()
    expected_profiles: dict[str, ModelProfile] = {
        "triage": "fast",
        "fast": "fast",
        "analyzer": "reasoning",
        "challenger": "reasoning",
        "judge": "reasoning",
    }

    with TestClient(application):
        gateway = application.state.llm_gateway
        assert isinstance(gateway, LLMGateway)
        assert application.state.independent_judge is not None
        assert application.state.hybrid_council_factory.keywords["llm_gateway"] is gateway
        for agent_id, profile in expected_profiles.items():
            routes = gateway.configured_routes_for(agent_id)
            assert len(routes) == 2
            assert all(route.provider_id == "ollama" for route in routes)
            assert all(route.model == get_model_name(profile) for route in routes)
            assert all(route.privacy_tier == "local" for route in routes)

    assert ollama_checks == [True]


@pytest.mark.parametrize(
    ("variable", "value"),
    (("SDLC_DISABLE_LLM", "1"), ("PYTEST_CURRENT_TEST", "test:startup")),
)
def test_lifespan_skips_auto_init_when_disabled(
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
) -> None:
    monkeypatch.delenv("SDLC_DISABLE_LLM", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv(variable, value)
    monkeypatch.setattr(
        app_main,
        "create_llm_gateway",
        lambda **_: pytest.fail("disabled startup must not build the gateway"),
    )
    monkeypatch.setattr(
        app_main,
        "ensure_ollama_running",
        lambda: pytest.fail("disabled startup must not start Ollama"),
    )
    application = create_app()

    with TestClient(application):
        assert application.state.llm_gateway is None
        assert application.state.hybrid_council_factory is None
        assert application.state.independent_judge is None


def test_lifespan_does_not_auto_init_when_gateway_is_injected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SDLC_DISABLE_LLM", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    gateway = cast(LLMGateway, StubGateway())
    monkeypatch.setattr(
        app_main,
        "create_llm_gateway",
        lambda **_: pytest.fail("an injected gateway must not be rebuilt"),
    )
    monkeypatch.setattr(
        app_main,
        "ensure_ollama_running",
        lambda: pytest.fail("an injected gateway must not start Ollama"),
    )
    application = create_app(llm_gateway=gateway)

    with TestClient(application):
        assert application.state.llm_gateway is gateway
        assert application.state.independent_judge is not None


def test_ensure_ollama_running_spawns_and_waits_for_local_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    requests = 0
    spawn_calls: list[tuple[list[str], dict[str, object]]] = []

    class Response:
        status = 200

        def __enter__(self) -> Response:
            return self

        def __exit__(self, *_args: object) -> None:
            pass

    class Process:
        def poll(self) -> None:
            return None

    def urlopen(url: str, *, timeout: float) -> Response:
        nonlocal requests
        assert url == "http://127.0.0.1:11434/api/tags"
        assert timeout > 0
        requests += 1
        if requests == 1:
            raise urllib.error.URLError("not running")
        return Response()

    def popen(arguments: list[str], **kwargs: object) -> Process:
        spawn_calls.append((arguments, kwargs))
        return Process()

    monkeypatch.setattr("app.llm.factory.urllib.request.urlopen", urlopen)
    monkeypatch.setattr("app.llm.factory.subprocess.Popen", popen)
    monkeypatch.setattr("app.llm.factory.time.sleep", lambda _: None)

    ensure_ollama_running(startup_timeout_seconds=1.0)

    assert requests == 2
    assert len(spawn_calls) == 1
    assert spawn_calls[0][0] == ["ollama", "serve"]


@pytest.mark.parametrize("timeout", (0.0, float("nan"), float("inf")))
def test_ensure_ollama_running_requires_bounded_timeouts(timeout: float) -> None:
    with pytest.raises(ValueError, match="timeouts and poll interval"):
        ensure_ollama_running(startup_timeout_seconds=timeout)
