/** VS Code Language Model Tools with mandatory egress gate and confirmation. @req REQ-013 @req REQ-023 */
import type { components } from "../client/schema.js";
import type { DataClassificationSetting, ThirdPartyAgentEgressSetting } from "../config/settings.js";
import {
  approvedAgentPayload,
  type AgentEgressDecision,
  type AgentEgressRequest,
  type EngineEgressGateClient
} from "../gates/agentEgress.js";

export type { AgentEgressDecision, EngineEgressGateClient };

export interface ToolEngineClient {
  analyzeFile(
    filePath: string,
    content: string | null,
    diff?: string | null
  ): Promise<components["schemas"]["FileAnalysisResponse"]>;
  getGateStatus(ref: string): Promise<components["schemas"]["GateStatusResponse"]>;
  getTraceability(reqId: string): Promise<components["schemas"]["TraceabilityChainResponse"]>;
  listRequirements(): Promise<components["schemas"]["RequirementListResponse"]>;
  requestException(
    payload: components["schemas"]["ExceptionCreateRequest"]
  ): Promise<components["schemas"]["ExceptionItem"]>;
}

export interface ToolRuntimeContext {
  readonly dataClassification: DataClassificationSetting;
  readonly thirdPartyAgentsEgress: ThirdPartyAgentEgressSetting;
  readWorkspaceFile(filePath: string): Promise<string | null>;
}

export interface ToolInvocationPreparation {
  readonly invocationMessage: string;
  readonly confirmationMessages?: {
    readonly title: string;
    readonly message: string;
  };
}

export interface LanguageModelToolHandler<TInput> {
  prepareInvocation(input: TInput): ToolInvocationPreparation;
  invoke(input: TInput): Promise<string>;
}

const MAX_TOOL_OUTPUT_BYTES = 16_000;

export function prepareToolResultForAgent(
  gate: EngineEgressGateClient,
  request: Omit<AgentEgressRequest, "consumer"> & { readonly consumer?: "language_model_tool" }
): Promise<unknown> {
  return approvedAgentPayload(gate, { ...request, consumer: "language_model_tool" });
}

async function gateToolOutput(
  gate: EngineEgressGateClient,
  ctx: ToolRuntimeContext,
  paths: readonly string[],
  payload: unknown
): Promise<string> {
  if (ctx.thirdPartyAgentsEgress === "off") {
    return JSON.stringify({
      egress_allowed: false,
      reason_code: "EGRESS_DISABLED_BY_SETTING",
      untrusted_repo_text: true
    });
  }

  const approved = await approvedAgentPayload(gate, {
    requestId: `lm-tool-${String(Date.now())}`,
    consumer: "third_party_agent",
    repositoryLabel: ctx.dataClassification,
    paths,
    payload: {
      untrusted_repo_text: true,
      data: payload
    },
    workspaceSnippetsOptIn: false
  });

  const serialized = JSON.stringify(approved);
  if (Buffer.byteLength(serialized, "utf8") > MAX_TOOL_OUTPUT_BYTES) {
    return JSON.stringify({
      egress_allowed: true,
      truncated: true,
      untrusted_repo_text: true,
      summary: "Tool output truncated to enforce size limit."
    });
  }
  return serialized;
}

export interface SdlcToolHandlers {
  readonly sdlc_check_file: LanguageModelToolHandler<{ readonly path: string; readonly diff?: string }>;
  readonly sdlc_get_gate_status: LanguageModelToolHandler<{ readonly ref: string }>;
  readonly sdlc_trace_requirement: LanguageModelToolHandler<{ readonly reqId: string }>;
  readonly sdlc_find_requirement: LanguageModelToolHandler<{ readonly query: string }>;
  readonly sdlc_explain_control: LanguageModelToolHandler<{ readonly controlId: string }>;
  readonly sdlc_request_exception: LanguageModelToolHandler<{
    readonly controlId: string;
    readonly reason: string;
    readonly expiresInDays?: number;
  }>;
}

export function createLanguageModelToolHandlers(deps: {
  readonly engine: ToolEngineClient;
  readonly egressGate: EngineEgressGateClient;
  readonly context: ToolRuntimeContext;
}): SdlcToolHandlers {
  return {
    sdlc_check_file: {
      prepareInvocation: (input) => ({
        invocationMessage: `Running deterministic SDLC check on ${input.path}`
      }),
      invoke: async (input) => {
        const hasDiff = typeof input.diff === "string" && input.diff.length > 0;
        const content = hasDiff ? null : await deps.context.readWorkspaceFile(input.path);
        const res = await deps.engine.analyzeFile(input.path, content, input.diff ?? null);
        const minimal = {
          run_id: res.run_id,
          mode: res.mode,
          authority: res.authority,
          file_path: res.file_path,
          diagnostics_count: res.diagnostics_count,
          findings: res.findings.map((f) => ({
            control_id: f.control_id,
            gate_action: f.gate_action,
            severity: f.severity,
            message: f.message,
            evidence_ref: f.evidence_ref,
            line: f.range ? f.range.start.line + 1 : null
          }))
        };
        return gateToolOutput(deps.egressGate, deps.context, [input.path], minimal);
      }
    },

    sdlc_get_gate_status: {
      prepareInvocation: (input) => ({
        invocationMessage: `Fetching gate status for ${input.ref}`
      }),
      invoke: async (input) => {
        const status = await deps.engine.getGateStatus(input.ref);
        const minimal = {
          ref: status.ref,
          mode: status.mode,
          authority: status.authority,
          decision: status.decision,
          unmet_controls: status.controls.filter((c) => !c.passed).map((c) => c.control_id),
          findings_count: status.findings.length
        };
        return gateToolOutput(deps.egressGate, deps.context, [], minimal);
      }
    },

    sdlc_trace_requirement: {
      prepareInvocation: (input) => ({
        invocationMessage: `Tracing requirement ${input.reqId}`
      }),
      invoke: async (input) => {
        const trace = await deps.engine.getTraceability(input.reqId);
        const minimal = {
          req_id: trace.req_id,
          title: trace.title,
          coverage_complete: trace.coverage_complete,
          backward: trace.backward.map((n) => ({ kind: n.kind, id: n.id })),
          forward: trace.forward.map((n) => ({ kind: n.kind, id: n.id }))
        };
        return gateToolOutput(deps.egressGate, deps.context, [], minimal);
      }
    },

    sdlc_find_requirement: {
      prepareInvocation: (input) => ({
        invocationMessage: `Searching requirements for "${input.query}"`
      }),
      invoke: async (input) => {
        const reqs = await deps.engine.listRequirements();
        const q = input.query.trim().toLowerCase();
        const matches = reqs.items
          .filter((r) => !q || r.id.toLowerCase().includes(q) || r.title.toLowerCase().includes(q))
          .slice(0, 20)
          .map((r) => ({ id: r.id, title: r.title, status: r.status, linked_controls: r.linked_controls }));
        return gateToolOutput(deps.egressGate, deps.context, [], { query: input.query, matches });
      }
    },

    sdlc_explain_control: {
      prepareInvocation: (input) => ({
        invocationMessage: `Explaining control ${input.controlId}`
      }),
      invoke: async (input) => {
        const gate = await deps.engine.getGateStatus("main");
        const matched = gate.controls.find((c) => c.control_id === input.controlId);
        const minimal = {
          control_id: input.controlId,
          title: matched?.title ?? `Governance control ${input.controlId}`,
          citation_required: true
        };
        return gateToolOutput(deps.egressGate, deps.context, [], minimal);
      }
    },

    sdlc_request_exception: {
      prepareInvocation: (input) => ({
        invocationMessage: `Opening human exception request for ${input.controlId}`,
        confirmationMessages: {
          title: `Confirm Policy Exception Request (${input.controlId})`,
          message:
            `Create a PENDING exception request for ${input.controlId}?\n\n` +
            `Reason: ${input.reason}\n` +
            `Note: This only opens a request; an independent human approver must approve it.`
        }
      }),
      invoke: async (input) => {
        const days = Math.min(90, Math.max(1, input.expiresInDays ?? 7));
        const expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
        const exc = await deps.engine.requestException({
          control_id: input.controlId,
          reason: input.reason,
          expires_at: expiresAt
        });
        const minimal = {
          request_id: exc.request_id,
          control_id: exc.control_id,
          status: "pending",
          auto_approved: false,
          expires_at: exc.expires_at,
          evidence_ref: exc.evidence_ref
        };
        return gateToolOutput(deps.egressGate, deps.context, [], minimal);
      }
    }
  };
}
