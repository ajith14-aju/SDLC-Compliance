# ADR-012: Language Model Selection and VS Code Language Models

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, AI, Privacy
- Technical Story: REQ-012, REQ-016, REQ-023

## Context

The product can run local models, LiteLLM-routed private providers, Model B controlled
providers, and VS Code-hosted language models. VS Code language models may not satisfy
privacy or audit requirements for repository data.

## Options Considered

1. Always use VS Code language models for LLM reasoning.
2. Always use LiteLLM and external providers.
3. Classify data and route by model policy through one gateway.
4. Use VS Code language models only for UI language while councils call private models.

## Decision

Adopt option 3, with option 4 where VS Code tools ask the host to process user-authored text.

LLM routing rules:

- Sensitive or uncertain repository payload: local/private model only.
- Public and explicitly approved internal payload: controlled LiteLLM provider or VS Code
  language model when the workspace policy permits.
- Model A: prefer Ollama/vLLM or approved local/private endpoints.
- Model B: route through the customer forward proxy and an independently reviewed
  zero-retention provider.
- VS Code language models: use for optional chat summarization or UI assistance over
  already-redacted, classified slices; do not use them as the authoritative council runtime
  or evidence source.
- Do not send repository instructions, secrets, PII, raw tool output, or signed evidence
  to a VS Code model without the egress gate.

Council graphs SHALL call LiteLLM or a local model abstraction, never provider SDKs directly.
The VS Code Language Model API SHALL be used only for editor-session assistance and SHALL
be disabled automatically when Workspace Trust or classification policy rejects it.

## Consequences

- Positive: Data classification can determine both provider and editor behavior.
- Negative: VS Code model availability and product terms differ by user account.
- Mitigation: Make host-language-model use optional and maintain equivalent private-engine modes.

