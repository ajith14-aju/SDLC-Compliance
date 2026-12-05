# ADR-008: Privacy, Egress, and LLM Routing

- Status: Proposed
- Date: 2026-12-02
- Deciders: Principal Architect, Privacy, Security
- Technical Story: REQ-012, REQ-016, REQ-023

## Context

Repository content may contain source, credentials, PII, and security findings. Sensitive
or uncertain data can only reach local/private models. Uncontrolled model and agent
traffic requires classification, redaction, minimization, and policy audit.

## Options Considered

1. Direct provider SDK calls from councils.
2. LiteLLM gateway with a local/private model tier.
3. LiteLLM plus mandatory classifier/redactor and forward proxy.
4. Disable all third-party models.

## Decision

Adopt option 3.

- Use Microsoft Presidio and gitleaks behind a RedactionGateway interface.
- Classify payloads into public, internal, sensitive, and uncertain.
- Route sensitive or uncertain payloads only to local/private models.
- Permit third-party/VS Code language-model access only for public or approved internal
  slices that pass the egress gate and workspace policy.
- Require Model B provider terms that provide zero retention for prompts and outputs,
  and verify deletion contractually and operationally.
- Use a forward proxy to keep Model B provider traffic within approved data boundaries.
- Log classifier, policy version, omitted field categories, destination class, and run ID;
  never log secret values or raw redacted payloads.

## Implementation Contract

- `LLMGateway` is the provider-neutral `LLMProvider` boundary. Tier 0 supports scripted
  `FakeLLM` and local Ollama; Tier 1 supports LiteLLM routing to local/private and
  explicitly approved third-party models. Agent assignments set the provider, model,
  timeout, bounded retries, and zero-retention verification. Token usage is recorded
  without prompt or response contents. Local Ollama model names can be selected centrally
  through `app.llm.factory` profiles (`reasoning` defaults to `qwen3.5:4b`, `fast` to
  `phi4-mini`; `SDLC_LLM_REASONING_MODEL`, `SDLC_LLM_FAST_MODEL`, and `OLLAMA_HOST`
  override those defaults). By default, `fast` and `triage` agents use the fast profile;
  `analyzer`, `challenger`, `deep-review`, `deep_review`, and `judge` use reasoning.
  `create_llm_gateway` accepts per-agent `ollama_profiles`, registers the local provider
  when needed, and resolves those model names into the corresponding Ollama assignments.
  `create_app(llm_gateway=...)` injects a prebuilt gateway into hybrid-council creation
  and the independent judge. Without an injected gateway, FastAPI lifespan startup builds
  one from explicit inputs or local defaults (Ollama assignments for `fast`, `triage`,
  `analyzer`, `challenger`, and `judge`, plus a classifier/redactor egress gate) unless
  `SDLC_DISABLE_LLM=1` or `PYTEST_CURRENT_TEST` is set. Default policy disables
  third-party delivery. The default gate uses a process-local audit sink and is
  **NOT FOR PRODUCTION**; production callers must inject a durable, signed audit gate.
  When an assigned route uses Ollama, startup checks
  `http://127.0.0.1:11434/api/tags`, starts `ollama serve` if needed, and waits for
  readiness with a bounded timeout. Requests still use the gateway's egress policy,
  retries, and output-schema validation. Provider, assignment, egress-gate, and redactor
  defaults can each be overridden independently through `create_app`.
- Every outbound integration names a consumer class: VS Code language models, Language
  Model Tools, MCP clients, and PR comments use the same classification, minimization,
  redaction, size checks, kill switch, and metadata-only audit gate. The FastAPI route
  factory in `app.api.egress` requires the host to provide authentication before it is
  mounted. An extension adapter must use that authenticated gate; a local type/interface
  alone is not an approval.
- Third-party defaults contain finding ID, control ID, severity, file and line,
  engine-written explanation, and gate status only. Evidence bodies, source text, and
  secret values are excluded. Optional snippets require both workspace opt-in and
  policy enablement, and only public/internal, successfully classified, redacted slices
  can pass.
- Classification uncertainty is sensitive. Classifier/redactor/audit failures, an
  unset repository label, or a disabled egress switch do not authorize outbound data.
- Model B slicing and redaction happen on the client. The proxy uses authenticated
  TLS 1.3, validates response schema, request binding, digest, and signature before
  restoring client-only placeholders or returning state for a local commit. Each round
  is independently retryable. The hosted round handler keeps no session/progress state
  and emits no request-content logs; this does not claim physical memory zeroization.
- Model A report cache entries are keyed by workspace and project digest and are
  invalidated when the digest changes. In-memory retry/cache adapters are not
  production persistence or transactional storage.
- The Model B provider's "zero retention" statement is a claim until independently
  audited. It applies only to the managed host under review, not to editor-side
  Copilot, Claude Code, MCP clients, or other agents outside that host's boundary.

## Consequences

- Positive: Uncontrolled providers receive the minimum approved payload.
- Positive: Sensitive data remains in local/private infrastructure.
- Negative: Presidio and gitleaks can produce false negatives or degrade context.
- Mitigation: Fail closed for uncertain sensitive payloads and add human review paths.
- Negative: The editor and external agents have independent privacy and retention terms.
- Mitigation: Show the boundary at first use and require the engine egress gate before
  forwarding any payload to an uncontrolled consumer.

