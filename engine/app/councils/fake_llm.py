"""Deterministic scripted LLM for council interaction tests. @req REQ-020"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from threading import Lock
from typing import Any

from pydantic import BaseModel

from app.councils.contracts import AgentPrompt


class ScriptedFakeLLM:
    """Return queued responses by agent ID and capture exact structured requests."""

    def __init__(self, scripts: Mapping[str, Sequence[object]]) -> None:
        self._scripts = {agent_id: tuple(responses) for agent_id, responses in scripts.items()}
        self._positions: defaultdict[str, int] = defaultdict(int)
        self._lock = Lock()
        self.requests: list[AgentPrompt] = []

    def complete(self, prompt: AgentPrompt, output_schema: type[BaseModel]) -> object:
        """Consume exactly one response; exhausted or missing scripts fail loudly."""
        with self._lock:
            if prompt.agent_id not in self._scripts:
                raise RuntimeError(f"no fake response script for {prompt.agent_id!r}")
            index = self._positions[prompt.agent_id]
            responses = self._scripts[prompt.agent_id]
            if index >= len(responses):
                raise RuntimeError(f"fake response script exhausted for {prompt.agent_id!r}")
            self._positions[prompt.agent_id] = index + 1
            self.requests.append(prompt)
            response: Any = responses[index]
        return output_schema.model_validate(response)
