/** MCP server adapter over the typed engine API. @req REQ-013 */
import {
  approvedAgentPayload,
  type AgentEgressRequest,
  type EngineEgressGateClient
} from "../gates/agentEgress.js";

export function prepareMcpResultForClient(
  gate: EngineEgressGateClient,
  request: Omit<AgentEgressRequest, "consumer"> & { readonly consumer?: "mcp_client" }
): Promise<unknown> {
  return approvedAgentPayload(gate, { ...request, consumer: "mcp_client" });
}
