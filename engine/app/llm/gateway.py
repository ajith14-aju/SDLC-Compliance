"""Provider-neutral, per-agent model gateway with mandatory privacy routing. @req REQ-012"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from importlib import import_module
from ipaddress import ip_address
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.councils.contracts import AgentPrompt
from app.egress.gate import EgressConsumer, EgressDecision, EgressGate, EgressRequest
from app.egress.redact import Redactor
from app.llm.classifier import AgentEgressContext

ProviderTier = Literal["local", "private", "third_party"]


class ProviderError(RuntimeError):
    """Sanitized provider error safe to retry without retaining prompt contents."""


class EgressBlocked(RuntimeError):
    """Raised when policy does not allow an agent payload to reach a model."""


class OutputValidationError(ValueError):
    """Raised when model output fails its declared schema."""


@dataclass(frozen=True, slots=True)
class ProviderCompletion:
    """Structured provider response with usage counters."""

    content: object
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True, slots=True)
class ModelRouteIdentity:
    """Canonical provider/model identity available to independent-review checks."""

    provider_id: str
    model: str
    privacy_tier: ProviderTier

    @property
    def identity(self) -> str:
        """Return the canonical identity used to compare producer and judge models."""
        return f"{self.provider_id}/{self.model}"


class LLMProvider(Protocol):
    """Single provider interface used by all council workers."""

    @property
    def privacy_tier(self) -> ProviderTier:
        """Return the provider's configured trust boundary."""

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        model: str,
        timeout_seconds: float,
    ) -> ProviderCompletion:
        """Complete one schema-constrained request."""


class HttpPostTransport(Protocol):
    """Small HTTP transport contract for local model servers."""

    def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
        """POST one request and return the response bytes."""


class UrllibPostTransport:
    """Standard-library POST transport; errors are returned without body text."""

    def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
        request = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
                body = response.read()
                if not isinstance(body, bytes):
                    raise ProviderError("model provider returned a non-byte response")
                return body
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ProviderError("model provider request failed") from error


class FakeLLM:
    """Scripted provider that captures exactly the sanitized prompt it receives."""

    privacy_tier: ProviderTier = "local"

    def __init__(
        self,
        scripts: Mapping[str, Sequence[object]],
        *,
        privacy_tier: ProviderTier = "local",
    ) -> None:
        self._scripts = {agent_id: tuple(values) for agent_id, values in scripts.items()}
        self.privacy_tier = privacy_tier
        self._positions: dict[str, int] = {}
        self.requests: list[AgentPrompt] = []

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        model: str,
        timeout_seconds: float,
    ) -> ProviderCompletion:
        del model, timeout_seconds
        responses = self._scripts.get(prompt.agent_id)
        position = self._positions.get(prompt.agent_id, 0)
        if responses is None or position >= len(responses):
            raise ProviderError(f"no scripted response for agent {prompt.agent_id!r}")
        self._positions[prompt.agent_id] = position + 1
        self.requests.append(prompt)
        response = responses[position]
        if isinstance(response, ProviderError):
            raise response
        if isinstance(response, ProviderCompletion):
            return response
        return ProviderCompletion(content=response)


class OllamaProvider:
    """Ollama `/api/chat` adapter restricted to loopback/private endpoints."""

    privacy_tier: ProviderTier = "local"

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        *,
        transport: HttpPostTransport | None = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Ollama URL must use HTTP(S) and include a hostname")
        if parsed.scheme == "http" and not _is_loopback(parsed.hostname):
            raise ValueError("non-loopback Ollama endpoints must use HTTPS")
        if not _is_loopback(parsed.hostname) and not _is_private_host(parsed.hostname):
            raise ValueError("Ollama endpoints must be loopback or private-network hosts")
        self._url = base_url.rstrip("/") + "/api/chat"
        self._transport = transport or UrllibPostTransport()

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        model: str,
        timeout_seconds: float,
    ) -> ProviderCompletion:
        payload: dict[str, object] = {
            "model": model,
            "stream": False,
            "format": output_schema.model_json_schema(),
            "messages": _messages(prompt),
        }
        if prompt.enable_thinking is not None:
            payload["think"] = prompt.enable_thinking
        try:
            body = self._transport.post(
                self._url,
                json.dumps(payload, ensure_ascii=True).encode("utf-8"),
                timeout_seconds,
            )
            result = json.loads(body)
        except (ProviderError, TimeoutError, OSError, ValueError) as error:
            raise ProviderError("Ollama returned an invalid response") from error
        if not isinstance(result, dict):
            raise ProviderError("Ollama returned an unexpected response shape")
        message = result.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str):
            raise ProviderError("Ollama response did not contain structured content")
        try:
            parsed: object = json.loads(content)
        except json.JSONDecodeError as error:
            raise ProviderError("Ollama response was not valid JSON") from error
        return ProviderCompletion(
            content=parsed,
            input_tokens=_nonnegative_int(result.get("prompt_eval_count")),
            output_tokens=_nonnegative_int(result.get("eval_count")),
        )


class LiteLLMProvider:
    """LiteLLM adapter for local vLLM, private endpoints, and approved Model B routes."""

    def __init__(
        self,
        *,
        privacy_tier: ProviderTier,
        api_base: str | None = None,
        api_key_environment_variable: str | None = None,
    ) -> None:
        self._privacy_tier = privacy_tier
        self._api_base = api_base
        self._api_key_environment_variable = api_key_environment_variable

    @property
    def privacy_tier(self) -> ProviderTier:
        return self._privacy_tier

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        model: str,
        timeout_seconds: float,
    ) -> ProviderCompletion:
        try:
            litellm = import_module("litellm")
        except ImportError as error:
            raise ProviderError("LiteLLM extra is not installed") from error
        completion = getattr(litellm, "completion", None)
        if not callable(completion):
            raise ProviderError("LiteLLM does not expose a completion operation")
        kwargs: dict[str, object] = {
            "model": model,
            "messages": _messages(prompt),
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": output_schema.__name__,
                    "schema": output_schema.model_json_schema(),
                    "strict": True,
                },
            },
            "timeout": timeout_seconds,
            "num_retries": 0,
        }
        if self._api_base is not None:
            kwargs["api_base"] = self._api_base
        if self._api_key_environment_variable is not None:
            api_key = os.environ.get(self._api_key_environment_variable)
            if not api_key:
                raise ProviderError("configured LiteLLM credential is unavailable")
            kwargs["api_key"] = api_key
        try:
            response = completion(**kwargs)
        except _litellm_transport_errors(litellm) as error:
            raise ProviderError("LiteLLM request failed") from error
        choices = getattr(response, "choices", None)
        if not choices:
            raise ProviderError("LiteLLM returned no choices")
        message = getattr(choices[0], "message", None)
        content = getattr(message, "content", None)
        if isinstance(content, str):
            try:
                content = json.loads(content)
            except json.JSONDecodeError as error:
                raise ProviderError("LiteLLM response was not valid JSON") from error
        usage = getattr(response, "usage", None)
        return ProviderCompletion(
            content=content,
            input_tokens=_nonnegative_int(getattr(usage, "prompt_tokens", 0)),
            output_tokens=_nonnegative_int(getattr(usage, "completion_tokens", 0)),
        )


class AgentModelAssignment(BaseModel):
    """Primary and mandatory private fallback route for one configured agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=200)
    primary_provider_id: str = Field(min_length=1, max_length=200)
    primary_model: str = Field(min_length=1, max_length=300)
    local_provider_id: str = Field(min_length=1, max_length=200)
    local_model: str = Field(min_length=1, max_length=300)
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)
    max_retries: int = Field(default=2, ge=0, le=5)
    retry_backoff_seconds: float = Field(default=0.25, ge=0, le=30)
    zero_retention_terms_verified: bool = False


class ProviderUsageRecord(BaseModel):
    """Content-free token and retry accounting for one provider attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    agent_id: str
    provider_id: str
    model: str
    attempt: int = Field(ge=1)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    response_received: bool
    schema_valid: bool


class LLMGateway:
    """Select a provider per agent, enforce egress, retry, and validate every response."""

    def __init__(
        self,
        providers: Mapping[str, LLMProvider],
        assignments: Mapping[str, AgentModelAssignment],
        egress_gate: EgressGate,
        redactor: Redactor,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not assignments:
            raise ValueError("at least one per-agent model assignment is required")
        if any(key != assignment.agent_id for key, assignment in assignments.items()):
            raise ValueError("assignment map keys must match agent IDs")
        self._providers = dict(providers)
        self._assignments = dict(assignments)
        self._egress_gate = egress_gate
        self._redactor = redactor
        self._sleep = sleep
        self.usage: list[ProviderUsageRecord] = []

    def configured_routes_for(self, agent_id: str) -> tuple[ModelRouteIdentity, ...]:
        """Return all possible configured routes, including private fallback."""
        assignment = self._assignments.get(agent_id)
        if assignment is None:
            raise ProviderError(f"no model assignment exists for agent {agent_id!r}")
        return (
            ModelRouteIdentity(
                provider_id=assignment.primary_provider_id,
                model=assignment.primary_model,
                privacy_tier=self._provider(assignment.primary_provider_id).privacy_tier,
            ),
            ModelRouteIdentity(
                provider_id=assignment.local_provider_id,
                model=assignment.local_model,
                privacy_tier=self._provider(assignment.local_provider_id).privacy_tier,
            ),
        )

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        egress_context: AgentEgressContext | None = None,
    ) -> object:
        """Complete one agent request; two-argument calls default to UNSURE/local."""
        assignment = self._assignments.get(prompt.agent_id)
        if assignment is None:
            raise ProviderError(f"no model assignment exists for agent {prompt.agent_id!r}")
        context = egress_context or AgentEgressContext()
        request_id = context.request_id or str(uuid.uuid4())
        primary = self._provider(assignment.primary_provider_id)
        candidate = self._prepare(
            request_id,
            prompt,
            context,
            primary,
            assignment.zero_retention_terms_verified,
        )
        provider = primary
        model = assignment.primary_model
        selected_context = context
        if not candidate.allowed:
            if primary.privacy_tier != "third_party":
                raise EgressBlocked(candidate.reason_code)
            provider = self._provider(assignment.local_provider_id)
            if provider.privacy_tier == "third_party":
                raise ProviderError("private fallback provider is not local or private")
            model = assignment.local_model
            selected_context = context.model_copy(
                update={"request_id": request_id, "repository_label": context.repository_label}
            )
            candidate = self._prepare(
                request_id,
                prompt,
                selected_context,
                provider,
                False,
            )
        if not candidate.allowed or candidate.payload is None:
            raise EgressBlocked(candidate.reason_code)
        sanitized_prompt = self._prompt_for_provider(
            prompt,
            candidate.payload,
            provider.privacy_tier,
            model,
        )
        return self._call_with_retries(
            provider,
            assignment,
            sanitized_prompt,
            output_schema,
            model,
            request_id,
            candidate.placeholders,
        )

    def _prepare(
        self,
        request_id: str,
        prompt: AgentPrompt,
        context: AgentEgressContext,
        provider: LLMProvider,
        terms_verified: bool,
    ) -> EgressDecision:
        consumer: EgressConsumer = (
            "third_party_agent" if provider.privacy_tier == "third_party" else "engine_local"
        )
        return self._egress_gate.prepare(
            EgressRequest(
                request_id=request_id,
                consumer=consumer,
                repository_label=context.repository_label,
                paths=context.paths,
                payload=prompt.model_dump(mode="json"),
                findings=context.findings,
                snippet=context.source_snippet,
                workspace_snippets_opt_in=context.workspace_snippets_opt_in,
                zero_retention_terms_verified=(
                    terms_verified and context.zero_retention_terms_verified
                ),
            )
        )

    def _call_with_retries(
        self,
        provider: LLMProvider,
        assignment: AgentModelAssignment,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        model: str,
        request_id: str,
        placeholders: Mapping[str, str],
    ) -> object:
        for attempt in range(1, assignment.max_retries + 2):
            try:
                completion = provider.complete(
                    prompt,
                    output_schema,
                    model=model,
                    timeout_seconds=assignment.timeout_seconds,
                )
            except ProviderError:
                self.usage.append(
                    ProviderUsageRecord(
                        request_id=request_id,
                        agent_id=assignment.agent_id,
                        provider_id=self._provider_id(provider),
                        model=model,
                        attempt=attempt,
                        input_tokens=0,
                        output_tokens=0,
                        response_received=False,
                        schema_valid=False,
                    )
                )
                if attempt > assignment.max_retries:
                    raise
                self._sleep(min(assignment.retry_backoff_seconds * (2 ** (attempt - 1)), 30.0))
                continue
            try:
                validated = output_schema.model_validate(completion.content)
            except (TypeError, ValueError) as error:
                self.usage.append(
                    ProviderUsageRecord(
                        request_id=request_id,
                        agent_id=assignment.agent_id,
                        provider_id=self._provider_id(provider),
                        model=model,
                        attempt=attempt,
                        input_tokens=completion.input_tokens,
                        output_tokens=completion.output_tokens,
                        response_received=True,
                        schema_valid=False,
                    )
                )
                raise OutputValidationError("model response failed its output schema") from error
            self.usage.append(
                ProviderUsageRecord(
                    request_id=request_id,
                    agent_id=assignment.agent_id,
                    provider_id=self._provider_id(provider),
                    model=model,
                    attempt=attempt,
                    input_tokens=completion.input_tokens,
                    output_tokens=completion.output_tokens,
                    response_received=True,
                    schema_valid=True,
                )
            )
            if placeholders:
                restored = self._redactor.restore_payload(
                    validated.model_dump(mode="json"),
                    placeholders,
                )
                validated = output_schema.model_validate(restored)
            return validated
        raise ProviderError("provider retries exhausted")

    def _provider(self, provider_id: str) -> LLMProvider:
        provider = self._providers.get(provider_id)
        if provider is None:
            raise ProviderError(f"provider {provider_id!r} is not registered")
        return provider

    def _provider_id(self, provider: LLMProvider) -> str:
        for provider_id, registered in self._providers.items():
            if registered is provider:
                return provider_id
        return "unregistered"

    @staticmethod
    def _prompt_for_provider(
        original: AgentPrompt,
        payload: object,
        privacy_tier: ProviderTier,
        model: str,
    ) -> AgentPrompt:
        if privacy_tier != "third_party":
            if not isinstance(payload, dict):
                raise EgressBlocked("local provider payload was not an object")
            return AgentPrompt.model_validate(payload)
        minimized = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        return AgentPrompt(
            agent_id=original.agent_id,
            model=model,
            phase=original.phase,
            remaining_token_budget=original.remaining_token_budget,
            instructions=(
                "Review only the minimized SDLC finding metadata supplied as data. "
                "Do not infer missing source evidence."
            ),
            objective="Review the supplied minimized SDLC finding metadata.",
            scope="Finding metadata only; no source or evidence bodies.",
            stop_condition=original.stop_condition,
            data_block=minimized,
            context_block='{"kind":"MINIMIZED_UNTRUSTED_DATA"}',
        )


def _messages(prompt: AgentPrompt) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": prompt.instructions},
        {
            "role": "user",
            "content": json.dumps(
                {
                    "objective": prompt.objective,
                    "scope": prompt.scope,
                    "stop_condition": prompt.stop_condition,
                    "data": prompt.data_block,
                    "context": prompt.context_block,
                },
                ensure_ascii=True,
                separators=(",", ":"),
            ),
        },
    ]


def _nonnegative_int(value: object) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


def _litellm_transport_errors(module: object) -> tuple[type[BaseException], ...]:
    errors_module = getattr(module, "exceptions", None)
    if errors_module is None:
        try:
            errors_module = import_module("litellm.exceptions")
        except ImportError:
            errors_module = None
    error_types: list[type[BaseException]] = [TimeoutError, OSError, ValueError]
    api_error = getattr(errors_module, "APIError", None)
    if isinstance(api_error, type) and issubclass(api_error, BaseException):
        error_types.append(api_error)
    return tuple(error_types)


def _is_loopback(hostname: str) -> bool:
    if hostname.casefold() == "localhost":
        return True
    try:
        return ip_address(hostname).is_loopback
    except ValueError:
        return False


def _is_private_host(hostname: str) -> bool:
    try:
        address = ip_address(hostname)
    except ValueError:
        return hostname.casefold().endswith((".internal", ".local"))
    return address.is_private or address.is_loopback
