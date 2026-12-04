/** Require an engine-approved projection before returning data to an external model or agent. @req REQ-023 */
export type ExternalEgressConsumer =
  | "third_party_agent"
  | "vscode_lm"
  | "language_model_tool"
  | "mcp_client"
  | "pr_comment";

export interface AgentEgressRequest {
  readonly requestId: string;
  readonly consumer: ExternalEgressConsumer;
  readonly repositoryLabel: "public" | "internal" | "sensitive" | "unsure";
  readonly paths: readonly string[];
  readonly payload: unknown;
  readonly snippet?: string;
  readonly workspaceSnippetsOptIn: boolean;
}

export interface AgentEgressDecision {
  readonly requestId: string;
  readonly allowed: boolean;
  readonly payload: unknown;
  readonly reasonCode: string;
}

export interface EngineEgressGateClient {
  prepare(request: AgentEgressRequest): Promise<AgentEgressDecision>;
}

export async function approvedAgentPayload(
  gate: EngineEgressGateClient,
  request: AgentEgressRequest
): Promise<unknown> {
  const decision = await gate.prepare(request);
  if (!decision.allowed || decision.payload === null) {
    throw new Error(`Engine egress policy blocked ${request.consumer}: ${decision.reasonCode}`);
  }
  return decision.payload;
}
