"""Classifier, redaction, minimization, routing, and audit-log tests. @req REQ-023"""

from __future__ import annotations

import json
import sys
from types import ModuleType, SimpleNamespace

import pytest
from app.councils.contracts import AgentPrompt
from app.egress.classify import (
    ClassificationDecision,
    DataClassifier,
    DetectionSpan,
    TextDetector,
)
from app.egress.gate import (
    EgressGate,
    EgressPolicy,
    EgressRequest,
    InMemoryEgressAuditSink,
)
from app.egress.minimal_payload import MinimalFinding
from app.egress.redact import Redactor
from app.egress.settings import GateFailureSettings
from app.llm import factory as llm_factory
from app.llm.cache import ModelAReportCache
from app.llm.classifier import AgentEgressContext
from app.llm.gateway import (
    AgentModelAssignment,
    FakeLLM,
    LiteLLMProvider,
    LLMGateway,
    OllamaProvider,
    OutputValidationError,
    ProviderCompletion,
    ProviderError,
)
from pydantic import BaseModel

_CANARY = "SensitiveCanaryValue_98234"


class NoMatches:
    """Local test detector that reports no secret or PII spans."""

    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


class MatchingDetector:
    """Deterministic detector used to model a gitleaks hit."""

    def __init__(self, value: str) -> None:
        self.value = value

    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        start = text.find(self.value)
        if start < 0:
            return ()
        return (DetectionSpan(start, start + len(self.value), "secret"),)


class FakeOutput(BaseModel):
    message: str


class RecordingFakeLLM(FakeLLM):
    """Fake provider that also records the model selected by the gateway."""

    def __init__(self, scripts: dict[str, list[object]]) -> None:
        super().__init__(scripts)
        self.models: list[str] = []

    def complete(
        self,
        prompt: AgentPrompt,
        output_schema: type[BaseModel],
        *,
        model: str,
        timeout_seconds: float,
    ) -> ProviderCompletion:
        self.models.append(model)
        return super().complete(
            prompt,
            output_schema,
            model=model,
            timeout_seconds=timeout_seconds,
        )


def _gate(
    *,
    repository_label: str = "public",
    detector: TextDetector | None = None,
    enabled: bool = True,
    allow_snippets: bool = False,
) -> tuple[EgressGate, InMemoryEgressAuditSink, Redactor]:
    secret_detector = detector or NoMatches()
    pii_detector = NoMatches()
    classifier = DataClassifier(secret_detector, pii_detector)
    redactor = Redactor(
        b"r" * 32,
        secret_detector=secret_detector,
        pii_detector=pii_detector,
    )
    audit = InMemoryEgressAuditSink()
    gate = EgressGate(
        classifier,
        redactor,
        audit,
        EgressPolicy(
            enabled=enabled,
            third_party_zero_retention_terms_configured=True,
            allow_snippets_nonsensitive=allow_snippets,
        ),
    )
    return gate, audit, redactor


def test_secret_redaction_uses_stable_client_only_placeholder() -> None:
    redactor = Redactor(b"r" * 32, secret_detector=NoMatches(), pii_detector=NoMatches())
    source = f'password = "{_CANARY}"'

    first = redactor.redact(source)
    second = redactor.redact(source)

    assert _CANARY not in first.text
    assert "<REDACTED_SECRET_" in first.text
    assert first.text == second.text
    assert redactor.restore(first.text, first.placeholders) == source
    assert _CANARY in first.placeholders.values()
    assert _CANARY not in json.dumps({"text": first.text})


def test_sensitive_slice_never_reaches_fake_third_party_provider() -> None:
    gate, _, redactor = _gate(detector=MatchingDetector(_CANARY), allow_snippets=True)
    third_party = FakeLLM(
        {"reviewer": [{"message": "third-party response"}]},
        privacy_tier="third_party",
    )
    local = FakeLLM({"reviewer": [{"message": "private response"}]})
    gateway = LLMGateway(
        {"managed": third_party, "local": local},
        {
            "reviewer": AgentModelAssignment(
                agent_id="reviewer",
                primary_provider_id="managed",
                primary_model="approved/test-model",
                local_provider_id="local",
                local_model="ollama/local",
                max_retries=0,
                zero_retention_terms_verified=True,
            )
        },
        gate,
        redactor,
        sleep=lambda _: None,
    )
    prompt = AgentPrompt(
        agent_id="reviewer",
        model="approved/test-model",
        phase="review",
        remaining_token_budget=100,
        instructions="Review the supplied content.",
        objective="Review the changed file.",
        scope="One source slice.",
        stop_condition="one_round",
        data_block=f'{{"source":"{_CANARY}"}}',
        context_block="{}",
    )
    finding = MinimalFinding(
        finding_id="F-001",
        control_id="CTRL-SEC-001",
        severity="high",
        file_line="src/app.py:12",
        explanation="A verified secret scan found a credential.",
        gate_status="fail",
    )

    result = gateway.complete(
        prompt,
        FakeOutput,
        egress_context=AgentEgressContext(
            request_id="egress-sensitive-1",
            repository_label="public",
            paths=("src/app.py",),
            findings=(finding,),
            source_snippet=f'password = "{_CANARY}"',
            workspace_snippets_opt_in=True,
            zero_retention_terms_verified=True,
        ),
    )

    assert isinstance(result, FakeOutput)
    assert result.message == "private response"
    assert third_party.requests == []
    assert len(local.requests) == 1
    assert _CANARY not in local.requests[0].data_block
    assert "<REDACTED_SECRET_" in local.requests[0].data_block


def test_third_party_payload_is_minimal_and_snippets_require_opt_in() -> None:
    gate, audit, _ = _gate(allow_snippets=True)
    finding = MinimalFinding(
        finding_id="F-002",
        control_id="CTRL-SEC-002",
        severity="medium",
        file_line="src/service.py:8",
        explanation="The verified check found a missing guard.",
        gate_status="fail",
    )
    request = EgressRequest(
        request_id="egress-public-1",
        consumer="language_model_tool",
        repository_label="public",
        payload={"source": "MUST_NOT_BE_FORWARDED"},
        findings=(finding,),
        snippet="def safe_function():\n    return 1",
        workspace_snippets_opt_in=True,
        zero_retention_terms_verified=True,
    )

    decision = gate.prepare(request)

    assert decision.allowed
    serialized = json.dumps(decision.payload)
    assert "safe_function" in serialized
    assert "MUST_NOT_BE_FORWARDED" not in serialized
    assert "evidence_ref" not in serialized
    assert len(audit.entries) == 1
    assert audit.entries[0].action == "allow"
    assert audit.entries[0].consumer == "language_model_tool"


def test_snippet_is_omitted_when_workspace_opt_in_is_false() -> None:
    gate, _, _ = _gate(allow_snippets=True)
    decision = gate.prepare(
        EgressRequest(
            request_id="egress-no-opt-in",
            consumer="mcp_client",
            repository_label="public",
            payload={"source": "not forwarded"},
            snippet="def private_context(): pass",
            workspace_snippets_opt_in=False,
            zero_retention_terms_verified=True,
        )
    )

    assert decision.allowed
    assert "snippets" not in json.dumps(decision.payload)
    assert "private_context" not in json.dumps(decision.payload)


def test_sensitive_or_unsure_slices_never_include_opt_in_snippets() -> None:
    gate, audit, _ = _gate(detector=MatchingDetector(_CANARY), allow_snippets=True)
    sensitive = gate.prepare(
        EgressRequest(
            request_id="egress-secret-1",
            consumer="mcp_client",
            repository_label="public",
            payload={"summary": "result"},
            findings=(
                MinimalFinding(
                    finding_id="F-003",
                    control_id="CTRL-SEC-003",
                    severity="high",
                    file_line="src/a.py:3",
                    explanation="Verified explanation.",
                    gate_status="fail",
                ),
            ),
            snippet=f"const token = '{_CANARY}'",
            workspace_snippets_opt_in=True,
            zero_retention_terms_verified=True,
        )
    )
    unsure = gate.prepare(
        EgressRequest(
            request_id="egress-unsure-1",
            consumer="third_party_agent",
            repository_label="unsure",
            payload={"summary": "result"},
            snippet="function process() {}",
            workspace_snippets_opt_in=True,
            zero_retention_terms_verified=True,
        )
    )

    assert not sensitive.allowed
    assert sensitive.classification == "sensitive"
    assert _CANARY not in json.dumps(sensitive.payload)
    assert not unsure.allowed
    assert unsure.classification == "unsure"
    assert all(entry.action == "block" for entry in audit.entries)


@pytest.mark.parametrize(
    "consumer",
    (
        "engine_local",
        "third_party_agent",
        "model_b_host",
        "vscode_lm",
        "language_model_tool",
        "mcp_client",
        "pr_comment",
    ),
)
def test_kill_switch_blocks_all_agent_consumers_and_logs_each_attempt(consumer: str) -> None:
    gate, audit, _ = _gate(enabled=False)

    decision = gate.prepare(
        EgressRequest(
            request_id=f"kill-switch-{consumer}",
            consumer=consumer,
            repository_label="public",
            payload={"answer": "must not leave"},
        )
    )

    assert not decision.allowed
    assert decision.payload is None
    assert decision.reason_code == "egress_kill_switch_off"
    assert len(audit.entries) == 1
    assert audit.entries[0].request_id == decision.request_id
    assert audit.entries[0].action == "block"


def test_local_payload_is_redacted_and_every_attempt_is_audited() -> None:
    gate, audit, _ = _gate()
    decision = gate.prepare(
        EgressRequest(
            request_id="local-redact-1",
            consumer="engine_local",
            repository_label="public",
            payload={"source": f'password="{_CANARY}"'},
        )
    )

    assert decision.allowed
    assert _CANARY not in json.dumps(decision.payload)
    assert "<REDACTED_SECRET_" in json.dumps(decision.payload)
    assert _CANARY not in json.dumps(audit.entries[0].model_dump(mode="json"))
    assert audit.entries[0].redaction_count >= 1


def test_sensitive_path_and_unavailable_classifiers_fail_closed() -> None:
    class Unavailable:
        def scan(self, text: str) -> tuple[DetectionSpan, ...]:
            del text
            from app.egress.classify import ClassifierUnavailable

            raise ClassifierUnavailable("test detector unavailable")

    classifier = DataClassifier(Unavailable(), NoMatches())
    path_result: ClassificationDecision = classifier.classify(
        "ordinary text",
        repository_label="public",
        paths=("config/private-key.pem",),
    )
    unavailable_result = classifier.classify("ordinary text", repository_label="public")

    assert path_result.classification == "sensitive"
    assert "sensitive_path" in path_result.reasons
    assert unavailable_result.classification == "unsure"
    assert unavailable_result.must_stay_private


def test_gate_settings_only_allow_advisory_availability_fail_open() -> None:
    settings = GateFailureSettings(
        mode="local",
        gate_modes={"availability": "fail_open"},
    )
    assert (
        settings.on_failure("availability", outcome="warn", advisory_only=True)
        == "continue_advisory"
    )
    assert settings.on_failure("availability", outcome="block", advisory_only=True) == "block"
    with pytest.raises(ValueError, match="security gates must fail closed"):
        GateFailureSettings(
            mode="model_b",
            gate_modes={"response_integrity": "fail_open"},
        )


def test_model_a_report_cache_invalidates_on_project_change() -> None:
    cache = ModelAReportCache()
    cache.put("workspace-1", "digest-one", "readiness", {"status": "pass"})

    assert cache.get("workspace-1", "digest-one", "readiness") == {"status": "pass"}
    assert cache.get("workspace-1", "digest-two", "readiness") is None


def test_gateway_retries_and_accounts_tokens_without_recording_prompt_content() -> None:
    gate, _, redactor = _gate()
    provider = FakeLLM(
        {
            "reviewer": [
                ProviderError("temporary failure"),
                ProviderCompletion(
                    content={"message": "validated"},
                    input_tokens=12,
                    output_tokens=7,
                ),
            ]
        }
    )
    gateway = LLMGateway(
        {"local": provider},
        {
            "reviewer": AgentModelAssignment(
                agent_id="reviewer",
                primary_provider_id="local",
                primary_model="ollama/local",
                local_provider_id="local",
                local_model="ollama/local",
                max_retries=1,
                retry_backoff_seconds=0,
            )
        },
        gate,
        redactor,
        sleep=lambda _: None,
    )
    prompt = AgentPrompt(
        agent_id="reviewer",
        model="ollama/local",
        phase="review",
        remaining_token_budget=100,
        instructions="Review content.",
        objective="Review the change.",
        scope="One file.",
        stop_condition="one_round",
        data_block="ordinary non-sensitive content",
        context_block="{}",
    )

    result = gateway.complete(
        prompt,
        FakeOutput,
        egress_context=AgentEgressContext(
            request_id="retry-accounting-1",
            repository_label="public",
        ),
    )

    assert isinstance(result, FakeOutput)
    assert result.message == "validated"
    assert [record.response_received for record in gateway.usage] == [False, True]
    assert gateway.usage[1].input_tokens == 12
    assert gateway.usage[1].output_tokens == 7
    assert all(not hasattr(record, "prompt") for record in gateway.usage)


def test_ollama_profiles_route_through_egress_and_output_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for variable in ("SDLC_LLM_FAST_MODEL", "SDLC_LLM_REASONING_MODEL"):
        monkeypatch.delenv(variable, raising=False)

    gate, audit, redactor = _gate()
    ollama = RecordingFakeLLM(
        {
            "triage": [{"message": "fast response"}],
            "analyzer": [{"message": "reasoning response"}],
            "deep-review": [{"unexpected": "invalid output"}],
            "judge": [{"message": "judge response"}],
        }
    )
    fallback = FakeLLM({})
    monkeypatch.setattr(llm_factory, "get_ollama_provider", lambda: ollama)

    def assignment(agent_id: str) -> AgentModelAssignment:
        return AgentModelAssignment(
            agent_id=agent_id,
            primary_provider_id=llm_factory.OLLAMA_PROVIDER_ID,
            primary_model="configured/default",
            local_provider_id="fallback",
            local_model="private/fallback",
            max_retries=0,
        )

    gateway = llm_factory.create_llm_gateway(
        providers={"fallback": fallback},
        assignments={
            agent_id: assignment(agent_id)
            for agent_id in ("triage", "analyzer", "deep-review", "judge")
        },
        egress_gate=gate,
        redactor=redactor,
    )

    def complete(agent_id: str, request_id: str) -> object:
        return gateway.complete(
            AgentPrompt(
                agent_id=agent_id,
                model="configured/default",
                phase="review",
                remaining_token_budget=100,
                instructions="Review content.",
                objective="Review the change.",
                scope="One file.",
                stop_condition="one_round",
                data_block="ordinary non-sensitive content",
                context_block="{}",
            ),
            FakeOutput,
            egress_context=AgentEgressContext(
                request_id=request_id,
                repository_label="public",
            ),
        )

    fast_result = complete("triage", "profile-fast-1")
    reasoning_result = complete("analyzer", "profile-reasoning-1")
    judge_result = complete("judge", "profile-judge-1")

    assert isinstance(fast_result, FakeOutput)
    assert isinstance(reasoning_result, FakeOutput)
    assert isinstance(judge_result, FakeOutput)
    assert fast_result.message == "fast response"
    assert reasoning_result.message == "reasoning response"
    assert judge_result.message == "judge response"
    with pytest.raises(OutputValidationError):
        complete("deep-review", "profile-invalid-1")

    assert ollama.models == ["phi4-mini", "qwen3.5:4b", "qwen3.5:4b", "qwen3.5:4b"]
    assert [entry.action for entry in audit.entries] == ["allow"] * 4
    assert [record.schema_valid for record in gateway.usage] == [True, True, True, False]
    assert fallback.requests == []


def test_ollama_adapter_validates_structured_content_and_usage() -> None:
    class Transport:
        def __init__(self) -> None:
            self.payload: dict[str, object] | None = None
            self.timeout = 0.0

        def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
            assert url == "http://127.0.0.1:11434/api/chat"
            self.payload = json.loads(payload)
            self.timeout = timeout_seconds
            return (
                b'{"message":{"content":"{\\"message\\":\\"ollama\\"}"},'
                b'"prompt_eval_count":5,"eval_count":3}'
            )

    transport = Transport()
    provider = OllamaProvider(transport=transport)
    prompt = AgentPrompt(
        agent_id="reviewer",
        model="ollama/local",
        phase="review",
        remaining_token_budget=100,
        instructions="Review content.",
        objective="Review the change.",
        scope="One file.",
        stop_condition="one_round",
        data_block="redacted content",
        context_block="{}",
    )

    completion = provider.complete(
        prompt,
        FakeOutput,
        model="ollama/local",
        timeout_seconds=4.0,
    )

    assert completion.content == {"message": "ollama"}
    assert completion.input_tokens == 5
    assert completion.output_tokens == 3
    assert transport.timeout == 4.0
    assert transport.payload is not None
    assert transport.payload["stream"] is False


def test_litellm_gateway_retries_known_provider_errors_and_uses_schema_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class APIError(Exception):
        pass

    calls: list[dict[str, object]] = []

    def completion(**kwargs: object) -> object:
        calls.append(kwargs)
        if len(calls) == 1:
            raise APIError("provider failure")
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"message":"managed"}'))],
            usage=SimpleNamespace(prompt_tokens=15, completion_tokens=6),
        )

    fake_litellm = ModuleType("litellm")
    fake_litellm.completion = completion
    fake_litellm.exceptions = SimpleNamespace(APIError=APIError)
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    gate, _, redactor = _gate()
    gateway = LLMGateway(
        {
            "managed": LiteLLMProvider(privacy_tier="third_party"),
            "local": FakeLLM({"reviewer": [{"message": "fallback"}]}),
        },
        {
            "reviewer": AgentModelAssignment(
                agent_id="reviewer",
                primary_provider_id="managed",
                primary_model="approved/test-model",
                local_provider_id="local",
                local_model="ollama/local",
                max_retries=1,
                retry_backoff_seconds=0,
                zero_retention_terms_verified=True,
            )
        },
        gate,
        redactor,
        sleep=lambda _: None,
    )
    prompt = AgentPrompt(
        agent_id="reviewer",
        model="approved/test-model",
        phase="review",
        remaining_token_budget=100,
        instructions="Review content.",
        objective="Review the change.",
        scope="One finding.",
        stop_condition="one_round",
        data_block="untrusted content",
        context_block="{}",
    )

    result = gateway.complete(
        prompt,
        FakeOutput,
        egress_context=AgentEgressContext(
            request_id="litellm-retry-1",
            repository_label="public",
            zero_retention_terms_verified=True,
        ),
    )

    assert isinstance(result, FakeOutput)
    assert result.message == "managed"
    assert len(calls) == 2
    assert calls[1]["model"] == "approved/test-model"
    assert calls[1]["timeout"] == 30.0
    assert calls[1]["num_retries"] == 0
    response_format = calls[1]["response_format"]
    assert isinstance(response_format, dict)
    assert response_format["type"] == "json_schema"
    assert gateway.usage[-1].input_tokens == 15
    assert gateway.usage[-1].output_tokens == 6
