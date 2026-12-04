"""Stateless Model B, TLS boundary, integrity, and retry tests. @req REQ-012"""

from __future__ import annotations

import json
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from app.councils.contracts import AgentPrompt
from app.egress.classify import DataClassifier, DetectionSpan
from app.egress.gate import EgressGate, EgressPolicy, InMemoryEgressAuditSink
from app.egress.proxy import (
    ForwardProxyError,
    ModelBClientRoundRequest,
    ModelBForwardProxyClient,
    MutualTLS13Transport,
)
from app.egress.redact import Redactor
from app.egress.rounds import (
    InMemoryRoundProgressStore,
    LedgerRoundCommitter,
    ModelBRoundExecutor,
)
from app.egress.slicing import TreeSitterSliceExtractor
from app.host.stateless import (
    HostLogEntry,
    HostRoundRequest,
    HostRunResult,
    StatelessModelBHost,
)
from app.ledger.hashchain import JsonlLedger
from app.ledger.signing import LocalDevSigner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import BaseModel


class RoundOutput(BaseModel):
    decision: str


class NoMatches:
    def scan(self, text: str) -> tuple[DetectionSpan, ...]:
        del text
        return ()


class FakeNode:
    def __init__(
        self,
        start: int,
        end: int,
        *,
        children: tuple[FakeNode, ...] = (),
        start_point: tuple[int, int] = (0, 0),
        end_point: tuple[int, int] = (1, 0),
    ) -> None:
        self.start_byte = start
        self.end_byte = end
        self.children = children
        self.start_point = start_point
        self.end_point = end_point
        self.is_named = True
        self.has_error = False


class FakeTree:
    def __init__(self, root_node: FakeNode) -> None:
        self.root_node = root_node


class FakeParser:
    def parse(self, source: bytes) -> FakeTree:
        node = FakeNode(0, len(source))
        return FakeTree(FakeNode(0, len(source), children=(node,)))


class FakeRunner:
    def run(self, request: HostRoundRequest) -> HostRunResult:
        assert request.prompt.data_block
        return HostRunResult(
            output={"decision": "accepted"},
            new_blackboard_state={"round": request.round_number, "status": "complete"},
            logs=(HostLogEntry(event="round_complete", level="info", message="Round complete."),),
        )


class MemorySigner:
    @property
    def key_id(self) -> str:
        return "memory:test-key"

    def sign(self, message: bytes) -> bytes:
        return b"test-signature-" + message[:8]


class FakeTransport:
    def __init__(
        self,
        host: StatelessModelBHost,
        *,
        fail_once: bool = False,
        tamper: bool = False,
    ) -> None:
        self.host = host
        self.fail_once = fail_once
        self.tamper = tamper
        self.calls = 0
        self.payloads: list[dict[str, Any]] = []

    def post(self, url: str, payload: bytes, timeout_seconds: float) -> bytes:
        assert url.startswith("https://")
        assert timeout_seconds > 0
        self.calls += 1
        self.payloads.append(json.loads(payload))
        if self.fail_once and self.calls == 1:
            raise ForwardProxyError("temporary network failure")
        request = HostRoundRequest.model_validate(self.payloads[-1])
        response = self.host.handle(request)
        response_data = response.model_dump(mode="json")
        if self.tamper:
            response_data["output"] = {"decision": "tampered"}
        return json.dumps(response_data).encode("utf-8")


class StateWriter:
    def __init__(self) -> None:
        self.applied: list[str] = []

    def apply(self, request: HostRoundRequest, result: object) -> None:
        del result
        self.applied.append(request.request_id)


def _client_request(request_id: str = "round-req-1") -> ModelBClientRoundRequest:
    return ModelBClientRoundRequest(
        request_id=request_id,
        session_id="session-1",
        round_number=1,
        prompt=AgentPrompt(
            agent_id="design-reviewer",
            model="managed/model",
            phase="review",
            remaining_token_budget=100,
            instructions="Review the selected code.",
            objective="Check the selected implementation.",
            scope="One syntax node.",
            stop_condition="one_round",
            data_block="raw prompt source is replaced client-side",
            context_block="{}",
        ),
        state_slice={"requirement_ids": ["REQ-014"]},
        source_path="src/example.py",
        source_text="def transform(value):\n    return value\n",
        start_line=1,
        end_line=2,
        repository_label="public",
        workspace_snippets_opt_in=True,
        zero_retention_terms_verified=True,
    )


def _build_proxy(
    tmp_path: Path,
    *,
    fail_once: bool = False,
    tamper: bool = False,
) -> tuple[ModelBForwardProxyClient, FakeTransport, LocalDevSigner]:
    secret_detector = NoMatches()
    redactor = Redactor(
        b"r" * 32,
        secret_detector=secret_detector,
        pii_detector=NoMatches(),
    )
    gate = EgressGate(
        DataClassifier(secret_detector, NoMatches()),
        redactor,
        InMemoryEgressAuditSink(),
        EgressPolicy(
            third_party_zero_retention_terms_configured=True,
            allow_snippets_nonsensitive=True,
        ),
    )
    host_signer = LocalDevSigner(tmp_path / "host-keys" / "host-signing-key.json")
    host = StatelessModelBHost(FakeRunner(), host_signer)
    transport = FakeTransport(host, fail_once=fail_once, tamper=tamper)
    client = ModelBForwardProxyClient(
        endpoint="https://host.example.test/model-b/round",
        gate=gate,
        slicer=TreeSitterSliceExtractor(lambda _: FakeParser()),
        transport=transport,
        trusted_host_public_key=host_signer.public_key,
        redactor=redactor,
    )
    return client, transport, host_signer


def test_model_b_host_is_stateless_and_leaves_no_files(tmp_path: Path) -> None:
    runtime_directory = tmp_path / "host-runtime"
    runtime_directory.mkdir()
    before = tuple(tmp_path.rglob("*"))
    host = StatelessModelBHost(FakeRunner(), MemorySigner())
    request = HostRoundRequest(
        request_id="stateless-1",
        session_id="session-1",
        round_number=1,
        prompt=_client_request().prompt,
        state_slice={"round": 0},
    )

    response = host.handle(request)

    assert response.request_id == request.request_id
    assert response.output == {"decision": "accepted"}
    assert tuple(tmp_path.rglob("*")) == before
    assert not hasattr(host, "sessions")
    assert not hasattr(host, "request_logs")


def test_model_b_transport_requires_tls_1_3_and_client_certificate(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-client")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    certificate_path = tmp_path / "test-client.pem"
    private_key_path = tmp_path / "test-client-key.pem"
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    private_key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )

    transport = MutualTLS13Transport(
        ca_bundle=certificate_path,
        client_certificate=certificate_path,
        client_private_key=private_key_path,
    )

    assert transport.tls_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert transport.tls_context.maximum_version == ssl.TLSVersion.TLSv1_3


def test_tampered_host_response_is_rejected_before_local_commit(tmp_path: Path) -> None:
    client, _, _ = _build_proxy(tmp_path, tamper=True)

    with pytest.raises(ForwardProxyError, match="integrity validation"):
        client.execute_round(_client_request(), output_schema=RoundOutput)


def test_failed_round_retry_commits_one_ledger_entry(tmp_path: Path) -> None:
    client, transport, _ = _build_proxy(tmp_path, fail_once=True)
    ledger_signer = LocalDevSigner(tmp_path / "client-keys" / "client-key.json")
    ledger = JsonlLedger(tmp_path / "client-ledger.jsonl", ledger_signer)
    state_writer = StateWriter()
    executor = ModelBRoundExecutor(
        client,
        InMemoryRoundProgressStore(),
        LedgerRoundCommitter(
            ledger,
            state_writer,
            timestamp=lambda: "2026-12-03T00:00:00+00:00",
        ),
    )
    request = _client_request("retryable-round-1")

    with pytest.raises(ForwardProxyError):
        executor.execute(request, output_schema=RoundOutput)
    assert ledger.verify() == 0

    result = executor.execute(request, output_schema=RoundOutput)
    replay = executor.execute(request, output_schema=RoundOutput)

    assert result.output == {"decision": "accepted"}
    assert replay.output == result.output
    assert transport.calls == 2
    assert state_writer.applied == [request.request_id]
    assert ledger.verify() == 1


def test_proxy_sends_only_tree_sitter_slice_and_redacted_payload(tmp_path: Path) -> None:
    client, transport, _ = _build_proxy(tmp_path)

    client.execute_round(_client_request("slice-round-1"), output_schema=RoundOutput)

    sent = json.dumps(transport.payloads[0])
    assert "transform" in sent
    assert "raw prompt source is replaced client-side" not in sent
    assert "source_slice" in sent
