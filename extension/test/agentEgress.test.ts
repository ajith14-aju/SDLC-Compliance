import { describe, expect, it } from "vitest";
import {
  prepareChatContextForModel,
} from "../src/chat/core.js";
import { prepareToolResultForAgent } from "../src/tools/engineTools.js";
import {
  type AgentEgressDecision,
  type AgentEgressRequest,
  type EngineEgressGateClient,
} from "../src/gates/agentEgress.js";
import { prepareMcpResultForClient } from "../src/mcp/server.js";

class FakeEgressGate implements EngineEgressGateClient {
  readonly requests: AgentEgressRequest[] = [];

  constructor(private readonly allowed: boolean) {}

  prepare(request: AgentEgressRequest): Promise<AgentEgressDecision> {
    this.requests.push(request);
    return Promise.resolve({
      requestId: request.requestId,
      allowed: this.allowed,
      payload: this.allowed ? { findingId: "F-001" } : null,
      reasonCode: this.allowed ? "allowed" : "sensitive_or_uncertain",
    });
  }
}

const request = {
  requestId: "egress-test",
  repositoryLabel: "public" as const,
  paths: ["src/app.ts"],
  payload: { source: "must be projected by engine" },
  workspaceSnippetsOptIn: false,
};

describe("external-agent egress adapters", () => {
  it("uses the engine gate with a distinct consumer for each output path", async () => {
    const gate = new FakeEgressGate(true);

    await prepareChatContextForModel(gate, request);
    await prepareToolResultForAgent(gate, request);
    await prepareMcpResultForClient(gate, request);

    expect(gate.requests.map((item) => item.consumer)).toEqual([
      "vscode_lm",
      "language_model_tool",
      "mcp_client",
    ]);
  });

  it("does not return a payload when the engine gate blocks egress", async () => {
    const gate = new FakeEgressGate(false);

    await expect(prepareMcpResultForClient(gate, request)).rejects.toThrow(
      "Engine egress policy blocked mcp_client"
    );
  });
});
