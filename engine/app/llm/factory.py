"""Local model profiles for the provider-neutral LLM gateway. @req REQ-012"""

from __future__ import annotations

import math
import os
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Literal

from app.egress.gate import EgressGate
from app.egress.redact import Redactor
from app.llm.gateway import (
    AgentModelAssignment,
    LLMGateway,
    LLMProvider,
    OllamaProvider,
)

ModelProfile = Literal["reasoning", "fast"]
OLLAMA_PROVIDER_ID = "ollama"

DEFAULT_OLLAMA_PROFILES: Mapping[str, ModelProfile] = {
    "fast": "fast",
    "triage": "fast",
    "analyzer": "reasoning",
    "challenger": "reasoning",
    "deep-review": "reasoning",
    "deep_review": "reasoning",
    "judge": "reasoning",
}

MODEL_REGISTRY: Mapping[ModelProfile, str] = {
    "reasoning": "qwen3.5:4b",
    "fast": "phi4-mini",
}

_PROFILE_ENV_VARS: Mapping[ModelProfile, str] = {
    "reasoning": "SDLC_LLM_REASONING_MODEL",
    "fast": "SDLC_LLM_FAST_MODEL",
}
_PROFILE_TIMEOUT_SECONDS: Mapping[ModelProfile, float] = {
    "reasoning": 120.0,
    "fast": 30.0,
}
_DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"
_OLLAMA_TAGS_URL = "http://127.0.0.1:11434/api/tags"


def get_model_name(profile: ModelProfile = "reasoning") -> str:
    """Resolve a named local model profile, allowing an environment override."""
    if profile not in MODEL_REGISTRY:
        raise ValueError(f"unknown model profile: {profile!r}")

    configured_model = os.environ.get(_PROFILE_ENV_VARS[profile])
    if configured_model is None:
        return MODEL_REGISTRY[profile]
    model_name = configured_model.strip()
    if not model_name:
        raise ValueError(f"{_PROFILE_ENV_VARS[profile]} must not be empty")
    return model_name


def get_ollama_provider(host: str | None = None) -> OllamaProvider:
    """Create the local Ollama adapter using an optional host override."""
    resolved_host = (
        host if host is not None else os.environ.get("OLLAMA_HOST", _DEFAULT_OLLAMA_HOST)
    )
    return OllamaProvider(base_url=resolved_host)


def create_default_ollama_providers() -> dict[str, LLMProvider]:
    """Return the local Ollama provider used by zero-configuration app startup."""
    return {OLLAMA_PROVIDER_ID: get_ollama_provider()}


def create_default_ollama_assignments() -> dict[str, AgentModelAssignment]:
    """Create local-only assignments for the built-in fast and reasoning agents."""
    return {
        agent_id: AgentModelAssignment(
            agent_id=agent_id,
            primary_provider_id=OLLAMA_PROVIDER_ID,
            primary_model=MODEL_REGISTRY[profile],
            local_provider_id=OLLAMA_PROVIDER_ID,
            local_model=MODEL_REGISTRY[profile],
            timeout_seconds=_PROFILE_TIMEOUT_SECONDS[profile],
        )
        for agent_id, profile in DEFAULT_OLLAMA_PROFILES.items()
    }


def ensure_ollama_running(
    *,
    startup_timeout_seconds: float = 15.0,
    request_timeout_seconds: float = 1.0,
    poll_interval_seconds: float = 0.25,
) -> None:
    """Ping the local Ollama API, starting ``ollama serve`` if it is unavailable."""
    if not all(
        math.isfinite(value) and value > 0
        for value in (
            startup_timeout_seconds,
            request_timeout_seconds,
            poll_interval_seconds,
        )
    ):
        raise ValueError("Ollama startup timeouts and poll interval must be positive")
    if _ollama_is_available(request_timeout_seconds):
        return
    try:
        process = subprocess.Popen(
            ["ollama", "serve"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
    except OSError as error:
        raise RuntimeError(
            "could not start Ollama; ensure the ollama executable is installed"
        ) from error

    deadline = time.monotonic() + startup_timeout_seconds
    while True:
        if _ollama_is_available(request_timeout_seconds):
            return
        exit_code = process.poll()
        if exit_code is not None:
            raise RuntimeError(f"ollama serve exited before becoming ready (exit code {exit_code})")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Ollama did not become available before the startup timeout")
        time.sleep(min(poll_interval_seconds, remaining))


def _ollama_is_available(timeout_seconds: float) -> bool:
    try:
        with urllib.request.urlopen(_OLLAMA_TAGS_URL, timeout=timeout_seconds) as response:
            return bool(response.status == 200)
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def create_llm_gateway(
    providers: Mapping[str, LLMProvider],
    assignments: Mapping[str, AgentModelAssignment],
    egress_gate: EgressGate,
    redactor: Redactor,
    *,
    ollama_profiles: Mapping[str, ModelProfile] | None = None,
) -> LLMGateway:
    """Create the governed gateway with optional per-agent Ollama model profiles."""
    profiles = {
        agent_id: profile
        for agent_id, profile in DEFAULT_OLLAMA_PROFILES.items()
        if agent_id in assignments
        and OLLAMA_PROVIDER_ID
        in (
            assignments[agent_id].primary_provider_id,
            assignments[agent_id].local_provider_id,
        )
    }
    if ollama_profiles is not None:
        profiles.update(ollama_profiles)
    unknown_agents = set(profiles).difference(assignments)
    if unknown_agents:
        raise ValueError(f"Ollama profiles reference unassigned agents: {sorted(unknown_agents)}")

    resolved_assignments = dict(assignments)
    for agent_id, profile in profiles.items():
        assignment = assignments[agent_id]
        model_name = get_model_name(profile)
        updates: dict[str, str] = {}
        if assignment.primary_provider_id == OLLAMA_PROVIDER_ID:
            updates["primary_model"] = model_name
        if assignment.local_provider_id == OLLAMA_PROVIDER_ID:
            updates["local_model"] = model_name
        if not updates:
            raise ValueError(f"Ollama profile for agent {agent_id!r} has no Ollama-assigned route")
        resolved_assignments[agent_id] = assignment.model_copy(update=updates)

    resolved_providers = dict(providers)
    uses_ollama = any(
        OLLAMA_PROVIDER_ID in (assignment.primary_provider_id, assignment.local_provider_id)
        for assignment in assignments.values()
    )
    if uses_ollama and OLLAMA_PROVIDER_ID not in resolved_providers:
        resolved_providers[OLLAMA_PROVIDER_ID] = get_ollama_provider()

    return LLMGateway(
        resolved_providers,
        resolved_assignments,
        egress_gate,
        redactor,
    )
