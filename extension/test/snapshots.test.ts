// @req REQ-017 @req REQ-026
import { describe, expect, it } from "vitest";
import { handleSdlcChatTurn, type ChatEngineClient, type ChatStreamSink } from "../src/chat/core.js";
import type { EngineEgressGateClient } from "../src/gates/agentEgress.js";
import { initializeIfTrusted } from "../src/gates/workspaceTrust.js";

describe("Chat markdown snapshots & restricted mode", () => {
  it("matches snapshot for @sdlc /gate markdown output with control IDs", async () => {
    const markdown: string[] = [];
    const sink: ChatStreamSink = {
      progress: () => undefined,
      markdown: (m) => markdown.push(m),
      anchor: () => undefined,
      button: () => undefined
    };

    const engine: ChatEngineClient = {
      analyzeFile: () => {
        throw new Error("unused");
      },
      analyzeRequirement: () => {
        throw new Error("unused");
      },
      getGateStatus: (ref) =>
        Promise.resolve({
          ref,
          mode: "local",
          authority: "advisory",
          decision: "Warn",
          controls: [],
          findings: [
            {
              id: "fnd-snap-1",
              control_id: "CTRL-SEC-001",
              rule_id: "secret-check",
              stage: "security",
              severity: "warning",
              gate_action: "Warn",
              status: "open",
              message: "Potential credential detected.",
              file: "src/config.ts",
              range: { start: { line: 4, character: 0 }, end: { line: 4, character: 10 } },
              evidence_ref: "sha256:" + "a".repeat(64),
              fingerprint: "sha256:" + "b".repeat(64),
              tool: "sdlc-fast-analyzer",
              requirement_id: "REQ-028",
              remediation_hint: null
            }
          ],
          evaluated_at: "2026-12-03T10:00:00Z"
        }),
      listFindings: () => {
        throw new Error("unused");
      },
      getTraceability: () => {
        throw new Error("unused");
      },
      requestException: () => {
        throw new Error("unused");
      },
      getGoNoGoReport: () => {
        throw new Error("unused");
      },
      createEvidenceBundle: () => {
        throw new Error("unused");
      },
      verifyEvidenceBundle: () => {
        throw new Error("unused");
      }
    };

    const egressGate: EngineEgressGateClient = {
      prepare: (req) =>
        Promise.resolve({ requestId: req.requestId, allowed: true, payload: req.payload, reasonCode: "OK" })
    };

    await handleSdlcChatTurn(
      { engine, egressGate },
      {
        command: "gate",
        prompt: "main",
        historyPrompts: [],
        activeFilePath: undefined,
        activeFileContent: undefined,
        selectionText: undefined,
        gitDiff: undefined,
        referencedFiles: [],
        dataClassification: "sensitive",
        thirdPartyAgentsEgress: "minimal",
        failBehavior: "warn",
        isCancellationRequested: () => false
      },
      sink
    );

    expect(markdown.join("")).toMatchInlineSnapshot(`
      "**Mode:** \`local (advisory)\`

      ### Gate Decision for \`main\`: **Warn**

      | Control | Action | Severity | Message |
      | --- | --- | --- | --- |
      | \`CTRL-SEC-001\` | **Warn** | warning | Potential credential detected. |

      **Locations:**  
      "
    `);
  });

  it("blocks trusted initialization in untrusted restricted-mode workspaces", () => {
    let spawned = false;
    const ok = initializeIfTrusted(false, () => {
      spawned = true;
    });
    expect(ok).toBe(false);
    expect(spawned).toBe(false);
  });
});
