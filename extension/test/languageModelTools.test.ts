// @req REQ-013 @req REQ-023
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { AgentEgressDecision, AgentEgressRequest, EngineEgressGateClient } from "../src/gates/agentEgress.js";
import { createLanguageModelToolHandlers, type ToolEngineClient } from "../src/tools/engineTools.js";

interface ToolContribution {
  readonly name: string;
  readonly modelDescription: string;
  readonly userDescription: string;
  readonly toolReferenceName: string;
  readonly tags: readonly string[];
  readonly inputSchema: {
    readonly type: string;
    readonly properties: Record<string, unknown>;
    readonly required: readonly string[];
  };
}

const SENSITIVE_SNIPPET = 'const apiKey = "SENSITIVE_SNIPPET_CANARY_999";';

describe("Language Model Tools & Egress Gate", () => {
  it("declares valid schemas, descriptions, toolReferenceName, and tags in package.json", () => {
    const manifest = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8")
    ) as { readonly contributes: { readonly languageModelTools: readonly ToolContribution[] } };

    const tools = manifest.contributes.languageModelTools;
    const names = tools.map((t) => t.name);
    expect(names).toEqual([
      "sdlc_check_file",
      "sdlc_get_gate_status",
      "sdlc_trace_requirement",
      "sdlc_find_requirement",
      "sdlc_explain_control",
      "sdlc_request_exception"
    ]);

    for (const tool of tools) {
      expect(tool.modelDescription.length).toBeGreaterThan(10);
      expect(tool.userDescription.length).toBeGreaterThan(5);
      expect(tool.toolReferenceName.length).toBeGreaterThan(3);
      expect(tool.tags.length).toBeGreaterThanOrEqual(2);
      expect(tool.inputSchema.type).toBe("object");
      expect(tool.inputSchema.required.length).toBeGreaterThanOrEqual(1);
    }
  });

  it("requires confirmation for exception tool, strips sensitive snippets, and logs every egress event", async () => {
    const loggedEgress: AgentEgressRequest[] = [];
    const egressGate: EngineEgressGateClient = {
      prepare: (req: AgentEgressRequest): Promise<AgentEgressDecision> => {
        loggedEgress.push(req);
        expect(req.consumer).toBe("third_party_agent");
        expect(req.workspaceSnippetsOptIn).toBe(false);
        return Promise.resolve({
          requestId: req.requestId,
          allowed: true,
          payload: req.payload,
          reasonCode: "MINIMAL_APPROVED"
        });
      }
    };

    const mockEngine: ToolEngineClient = {
      analyzeFile: (filePath) =>
        Promise.resolve({
          run_id: "run-1",
          mode: "local",
          authority: "advisory",
          file_path: filePath,
          findings: [
            {
              id: "fnd-1",
              control_id: "CTRL-SEC-001",
              rule_id: "hardcoded-credential",
              stage: "security",
              severity: "error",
              gate_action: "Block",
              status: "open",
              message: "Potential hardcoded credential detected.",
              file: filePath,
              range: { start: { line: 0, character: 0 }, end: { line: 0, character: 10 } },
              evidence_ref: "sha256:" + "a".repeat(64),
              fingerprint: "sha256:" + "b".repeat(64),
              tool: "sdlc-fast-analyzer",
              requirement_id: "REQ-014",
              remediation_hint: "Use SecretStorage."
            }
          ],
          diagnostics_count: 1,
          evaluated_at: "2026-12-03T10:00:00Z"
        }),
      getGateStatus: (ref) =>
        Promise.resolve({
          ref,
          mode: "local",
          authority: "advisory",
          decision: "Block",
          controls: [
            {
              control_id: "CTRL-SEC-001",
              title: "No hardcoded secrets",
              action: "Block",
              passed: false,
              evidence_refs: ["sha256:" + "a".repeat(64)]
            }
          ],
          findings: [],
          evaluated_at: "2026-12-03T10:00:00Z"
        }),
      getTraceability: (reqId) =>
        Promise.resolve({
          req_id: reqId,
          title: "Identity",
          backward: [],
          forward: [],
          coverage_complete: true
        }),
      listRequirements: () =>
        Promise.resolve({
          items: [
            {
              id: "REQ-014",
              title: "Verified Principal Identity",
              status: "active",
              source_path: "docs/requirements/REQ-014.md",
              linked_controls: ["CTRL-SEC-001"]
            }
          ],
          page: { limit: 50, offset: 0, total: 1, has_more: false, next_offset: null }
        }),
      requestException: () =>
        Promise.resolve({
          request_id: "exc-1",
          control_id: "CTRL-SEC-001",
          finding_id: null,
          requested_by: "oidc:dev#001",
          approver_id: null,
          reason: "Migration window",
          expires_at: "2026-12-10T00:00:00Z",
          status: "pending",
          evidence_ref: "sha256:" + "c".repeat(64),
          effective: false
        })
    };

    const tools = createLanguageModelToolHandlers({
      engine: mockEngine,
      egressGate,
      context: {
        dataClassification: "internal",
        thirdPartyAgentsEgress: "minimal",
        readWorkspaceFile: () => Promise.resolve(SENSITIVE_SNIPPET)
      }
    });

    // Confirmation required for sdlc_request_exception; never auto-approves
    const prep = tools.sdlc_request_exception.prepareInvocation({
      controlId: "CTRL-SEC-001",
      reason: "Migration window"
    });
    expect(prep.confirmationMessages).toBeDefined();
    expect(prep.confirmationMessages?.message).toContain("independent human approver");

    const excOut = await tools.sdlc_request_exception.invoke({
      controlId: "CTRL-SEC-001",
      reason: "Migration window"
    });
    const parsedExc = JSON.parse(excOut) as {
      readonly data: { readonly auto_approved: boolean; readonly status: string };
    };
    expect(parsedExc.data.auto_approved).toBe(false);
    expect(parsedExc.data.status).toBe("pending");

    // Sensitive snippet absent from every tool output
    const outputs = [
      await tools.sdlc_check_file.invoke({ path: "src/secret.ts" }),
      await tools.sdlc_get_gate_status.invoke({ ref: "main" }),
      await tools.sdlc_trace_requirement.invoke({ reqId: "REQ-014" }),
      await tools.sdlc_find_requirement.invoke({ query: "REQ-014" }),
      await tools.sdlc_explain_control.invoke({ controlId: "CTRL-SEC-001" }),
      excOut
    ];

    for (const out of outputs) {
      expect(out).not.toContain(SENSITIVE_SNIPPET);
      expect(out).not.toContain("SENSITIVE_SNIPPET_CANARY_999");
    }
    expect(loggedEgress).toHaveLength(6);
  });
});
