"""Explicit egress adapters for editor models, tools, MCP, and PR comments. @req REQ-023"""

from __future__ import annotations

from typing import Literal

from app.egress.gate import EgressDecision, EgressGate, EgressRequest

ExternalConsumer = Literal[
    "third_party_agent",
    "vscode_lm",
    "language_model_tool",
    "mcp_client",
    "pr_comment",
]


def prepare_external_payload(
    gate: EgressGate,
    request: EgressRequest,
    *,
    consumer: ExternalConsumer,
) -> EgressDecision:
    """Require each uncontrolled integration to name its egress consumer class."""
    if request.consumer != consumer:
        raise ValueError("egress request consumer does not match the outbound integration")
    return gate.prepare(request)


def prepare_vscode_lm_payload(gate: EgressGate, request: EgressRequest) -> EgressDecision:
    """Apply the common gate before an extension invokes a VS Code language model."""
    return prepare_external_payload(gate, request, consumer="vscode_lm")


def prepare_language_model_tool_payload(
    gate: EgressGate,
    request: EgressRequest,
) -> EgressDecision:
    """Apply the common gate before returning a tool result to Copilot or Claude."""
    return prepare_external_payload(gate, request, consumer="language_model_tool")


def prepare_mcp_client_payload(gate: EgressGate, request: EgressRequest) -> EgressDecision:
    """Apply the common gate before serializing a response for an MCP client."""
    return prepare_external_payload(gate, request, consumer="mcp_client")


def prepare_pr_comment_payload(gate: EgressGate, request: EgressRequest) -> EgressDecision:
    """Apply the common gate before a repository comment is posted."""
    return prepare_external_payload(gate, request, consumer="pr_comment")
