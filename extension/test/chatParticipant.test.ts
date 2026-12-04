// @req REQ-013 @req REQ-017 @req REQ-023
import { describe, expect, it } from "vitest";
import {
  handleSdlcChatTurn,
  routeNaturalPrompt,
  type ChatActionButton,
  type ChatEngineClient,
  type ChatEvidenceAnchor,
  type ChatLanguageModelClient,
  type ChatStreamSink,
  type ChatTurnContext
} from "../src/chat/core.js";
import type { DiagnosticFinding } from "../src/client/apiClient.js";
import type { EngineEgressGateClient } from "../src/gates/agentEgress.js";

const SAMPLE_FINDING: DiagnosticFinding = {
  id: "fnd-1",
  control_id: "CTRL-SEC-001",
  rule_id: "hardcoded-credential",
  stage: "security",
  severity: "error",
  gate_action: "Block",
  status: "open",
  message: "Potential hardcoded credential detected.",
  file: "src/auth.ts",
  range: {
    start: { line: 9, character: 4 },
    end: { line: 9, character: 20 }
  },
  evidence_ref: "sha256:" + "a".repeat(64),
  fingerprint: "sha256:" + "b".repeat(64),
  tool: "sdlc-fast-analyzer",
  requirement_id: "REQ-014",
  remediation_hint: "Load credentials from SecretStorage."
};

function createMockEngine(
  mode: "local" | "server" = "local",
  authority: "advisory" | "authoritative" = "advisory"
): ChatEngineClient {
  return {
    analyzeFile: (filePath) =>
      Promise.resolve({
        run_id: "run-1",
        mode,
        authority,
        file_path: filePath,
        findings: [SAMPLE_FINDING],
        diagnostics_count: 1,
        evaluated_at: "2026-12-03T10:00:00Z"
      }),
    analyzeRequirement: (reqId) =>
      Promise.resolve({
        requirement_id: reqId,
        mode,
        authority,
        quality_score: 70,
        findings: [SAMPLE_FINDING],
        analyzed_at: "2026-12-03T10:00:00Z"
      }),
    getGateStatus: (ref) =>
      Promise.resolve({
        ref,
        mode,
        authority,
        decision: "Block",
        controls: [],
        findings: [SAMPLE_FINDING],
        evaluated_at: "2026-12-03T10:00:00Z"
      }),
    listFindings: () =>
      Promise.resolve({
        mode,
        authority,
        items: [SAMPLE_FINDING],
        page: { limit: 50, offset: 0, total: 1, has_more: false, next_offset: null }
      }),
    getTraceability: (reqId) =>
      Promise.resolve({
        req_id: reqId,
        title: "Identity Verification",
        backward: [{ kind: "policy", id: "POL-01", title: "Gate Policy", locator: "policies/rego/gate.rego" }],
        forward: [{ kind: "control", id: "CTRL-SEC-001", title: "No Secrets", locator: "src/auth.ts" }],
        coverage_complete: true
      }),
    requestException: () =>
      Promise.resolve({
        request_id: "exc-1",
        control_id: "CTRL-SEC-001",
        finding_id: null,
        requested_by: "oidc:dev#001",
        approver_id: null,
        reason: "Mock exception",
        expires_at: "2026-12-10T00:00:00Z",
        status: "pending",
        evidence_ref: "sha256:" + "c".repeat(64),
        effective: false
      }),
    getGoNoGoReport: (release) =>
      Promise.resolve({
        release,
        mode,
        authority,
        decision: "no_go",
        summary: "Blocking findings remain open.",
        controls: [],
        findings: [SAMPLE_FINDING],
        exceptions: [],
        generated_at: "2026-12-03T10:00:00Z",
        signature: "sig"
      }),
    createEvidenceBundle: (engagementId) =>
      Promise.resolve({
        bundle_id: "bnd-123",
        engagement_id: engagementId,
        sha256: "d".repeat(64),
        signature: "sig",
        stage_count: 7,
        created_at: "2026-12-03T10:00:00Z"
      }),
    verifyEvidenceBundle: (bundleId) =>
      Promise.resolve({
        bundle_id: bundleId,
        valid: true,
        sha256: "d".repeat(64),
        verified_stages: ["requirements", "design", "code", "tests", "scans", "approvals", "release"],
        errors: [],
        verified_at: "2026-12-03T10:00:00Z"
      })
  };
}

function createStreamRecorder(): {
  readonly sink: ChatStreamSink;
  readonly progress: string[];
  readonly markdown: string[];
  readonly anchors: ChatEvidenceAnchor[];
  readonly buttons: ChatActionButton[];
} {
  const progress: string[] = [];
  const markdown: string[] = [];
  const anchors: ChatEvidenceAnchor[] = [];
  const buttons: ChatActionButton[] = [];
  return {
    progress,
    markdown,
    anchors,
    buttons,
    sink: {
      progress: (m) => progress.push(m),
      markdown: (m) => markdown.push(m),
      anchor: (a) => anchors.push(a),
      button: (b) => buttons.push(b)
    }
  };
}

function baseContext(overrides: Partial<ChatTurnContext> = {}): ChatTurnContext {
  return {
    command: undefined,
    prompt: "",
    historyPrompts: [],
    activeFilePath: "src/auth.ts",
    activeFileContent: 'const secretCode = "DO_NOT_LEAK_SNIPPET_BODY";\n// @req REQ-014',
    selectionText: undefined,
    gitDiff: undefined,
    referencedFiles: [],
    dataClassification: "internal",
    thirdPartyAgentsEgress: "minimal",
    failBehavior: "block",
    isCancellationRequested: () => false,
    ...overrides
  };
}

describe("@sdlc Chat Participant", () => {
  it("routes natural prompts like 'is this PR ready?' to /gate", () => {
    expect(routeNaturalPrompt(undefined, "is this PR ready?")).toBe("gate");
    expect(routeNaturalPrompt(undefined, "go/no-go for release v1")).toBe("release");
    expect(routeNaturalPrompt(undefined, "trace #REQ-014")).toBe("trace");
  });

  it("ensures pass/fail comes only from engine data and LM receives NO snippet bodies", async () => {
    const lmPrompts: string[] = [];
    const mockLm: ChatLanguageModelClient = {
      summarize: (minimalPrompt) => {
        lmPrompts.push(minimalPrompt);
        return Promise.resolve("Everything looks PASS and safe to merge.");
      }
    };
    const egressGate: EngineEgressGateClient = {
      prepare: (req) => {
        expect(req.workspaceSnippetsOptIn).toBe(false);
        expect(req.snippet).toBeUndefined();
        return Promise.resolve({
          requestId: req.requestId,
          allowed: true,
          payload: req.payload,
          reasonCode: "OK"
        });
      }
    };

    const rec = createStreamRecorder();
    const res = await handleSdlcChatTurn(
      { engine: createMockEngine("server", "authoritative"), egressGate, languageModel: mockLm },
      baseContext({ prompt: "is this PR ready?" }),
      rec.sink
    );

    expect(res.command).toBe("gate");
    expect(res.usedLanguageModel).toBe(true);
    const fullMarkdown = rec.markdown.join("");
    expect(fullMarkdown).toContain("`server (authoritative)`");
    // Pass/fail decision comes strictly from engine data ("Block"), not LM output.
    expect(fullMarkdown).toContain("Gate Decision for `is`: **Block**");
    // LM prompt must not contain raw code snippet bodies.
    expect(lmPrompts).toHaveLength(1);
    expect(lmPrompts[0]).not.toContain("DO_NOT_LEAK_SNIPPET_BODY");
    expect(rec.anchors[0]?.filePath).toBe("src/auth.ts");
    expect(rec.anchors[0]?.line).toBe(10);
  });

  it("does not invoke vscode.lm when data classification is sensitive or egress is off", async () => {
    let lmCalled = false;
    const mockLm: ChatLanguageModelClient = {
      summarize: () => {
        lmCalled = true;
        return Promise.resolve("summary");
      }
    };
    const egressGate: EngineEgressGateClient = {
      prepare: (req) =>
        Promise.resolve({ requestId: req.requestId, allowed: true, payload: req.payload, reasonCode: "OK" })
    };

    const rec = createStreamRecorder();
    const res = await handleSdlcChatTurn(
      { engine: createMockEngine("local", "advisory"), egressGate, languageModel: mockLm },
      baseContext({ command: "security", dataClassification: "sensitive" }),
      rec.sink
    );

    expect(lmCalled).toBe(false);
    expect(res.usedLanguageModel).toBe(false);
    expect(rec.markdown.join("")).toContain("`local (advisory)`");
  });

  it("supports all 10 slash commands, #REQ-014 history, and offline fail-closed display", async () => {
    const egressGate: EngineEgressGateClient = {
      prepare: (req) =>
        Promise.resolve({ requestId: req.requestId, allowed: true, payload: req.payload, reasonCode: "OK" })
    };
    const engine = createMockEngine("local", "advisory");

    // /requirements with progress & #REQ-014 from history
    const reqRec = createStreamRecorder();
    await handleSdlcChatTurn(
      { engine, egressGate },
      baseContext({
        command: "requirements",
        activeFileContent: undefined,
        activeFilePath: undefined,
        historyPrompts: ["/trace #REQ-014"]
      }),
      reqRec.sink
    );
    expect(reqRec.progress[0]).toContain("Requirements council: 3 agents debating REQ-014");
    expect(reqRec.markdown.join("")).toContain("Requirement Analysis: `REQ-014`");

    // /design, /review, /trace, /exception, /release, /audit (create + verify), /explain
    for (const cmd of ["design", "review", "trace", "exception", "release", "audit", "explain"] as const) {
      const r = createStreamRecorder();
      const out = await handleSdlcChatTurn(
        { engine, egressGate },
        baseContext({ command: cmd, prompt: cmd === "audit" ? "" : "REQ-014 CTRL-SEC-001" }),
        r.sink
      );
      expect(out.command).toBe(cmd);
      expect(r.markdown.join("").length).toBeGreaterThan(10);
    }

    // Engine offline -> shows fail-closed policy
    const offlineEngine: ChatEngineClient = {
      ...engine,
      getGateStatus: () => Promise.reject(new Error("ECONNREFUSED"))
    };
    const offRec = createStreamRecorder();
    await handleSdlcChatTurn(
      { engine: offlineEngine, egressGate },
      baseContext({ command: "gate", failBehavior: "block" }),
      offRec.sink
    );
    expect(offRec.markdown.join("")).toContain("FAIL-CLOSED");
    expect(offRec.buttons[0]?.command).toBe("council-sdlc.restartEngine");
  });
});
