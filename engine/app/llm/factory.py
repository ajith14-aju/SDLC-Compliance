"""Local model profiles for the provider-neutral LLM gateway. @req REQ-012"""

from __future__ import annotations

import os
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

MODEL_REGISTRY: Mapping[ModelProfile, str] = {
    "reasoning": "qwen3.5:4b",
    "fast": "phi4-mini",
}

_PROFILE_ENV_VARS: Mapping[ModelProfile, str] = {
    "reasoning": "SDLC_LLM_REASONING_MODEL",
    "fast": "SDLC_LLM_FAST_MODEL",
}
_DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11434"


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


def create_llm_gateway(
    providers: Mapping[str, LLMProvider],
    assignments: Mapping[str, AgentModelAssignment],
    egress_gate: EgressGate,
    redactor: Redactor,
    *,
    ollama_profiles: Mapping[str, ModelProfile] | None = None,
) -> LLMGateway:
    """Create the governed gateway with optional per-agent Ollama model profiles."""
    profiles = ollama_profiles or {}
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
