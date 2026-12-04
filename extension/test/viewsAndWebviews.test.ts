// @req REQ-017
import { describe, expect, it } from "vitest";
import type { DiagnosticFinding } from "../src/client/apiClient.js";
import {
  bucketExceptions,
  buildGateStageModels,
  groupAndFilterFindings
} from "../src/views/treeModels.js";
import { dispatchWebviewMessage, type WebviewActionDeps } from "../src/views/webviewDispatcher.js";
import {
  buildWebviewHtml,
  generateCspNonce,
  type ExtensionToWebviewMessage
} from "../src/views/webviewProtocol.js";

const FINDINGS: readonly DiagnosticFinding[] = [
  {
    id: "f1",
    control_id: "CTRL-SEC-001",
    rule_id: "secret",
    stage: "security",
    severity: "error",
    gate_action: "Block",
    status: "open",
    message: "Secret found",
    file: "src/app.ts",
    range: { start: { line: 0, character: 0 }, end: { line: 0, character: 5 } },
    evidence_ref: "sha256:" + "a".repeat(64),
    fingerprint: "sha256:" + "b".repeat(64),
    tool: "sdlc-fast-analyzer",
    requirement_id: "REQ-014",
    remediation_hint: null
  },
  {
    id: "f2",
    control_id: "CTRL-REQ-001",
    rule_id: "ambiguity",
    stage: "requirements",
    severity: "warning",
    gate_action: "Warn",
    status: "open",
    message: "Vague term",
    file: "docs/requirements/REQ-001.md",
    range: null,
    evidence_ref: "sha256:" + "c".repeat(64),
    fingerprint: "sha256:" + "d".repeat(64),
    tool: "sdlc-requirements-council",
    requirement_id: "REQ-001",
    remediation_hint: null
  }
];

describe("SDLC Governance TreeViews & Webviews", () => {
  it("builds 6 gate stages with pass/warn/block state and unmet controls", () => {
    const stages = buildGateStageModels(FINDINGS, []);
    expect(stages.map((s) => s.label)).toEqual([
      "Requirements",
      "Design",
      "Code",
      "Test & Security",
      "CI/CD",
      "Release"
    ]);
    expect(stages[0]?.state).toBe("warn");
    expect(stages[1]?.state).toBe("pass");
    expect(stages[3]?.state).toBe("block");
    expect(stages[3]?.unmetControls[0]?.controlId).toBe("CTRL-SEC-001");
  });

  it("groups and filters findings and buckets exceptions", () => {
    const byControl = groupAndFilterFindings(FINDINGS, "control", "SEC");
    expect(byControl).toHaveLength(1);
    expect(byControl[0]?.groupKey).toBe("CTRL-SEC-001");

    const now = Date.parse("2026-12-03T12:00:00Z");
    const buckets = bucketExceptions(
      [
        {
          request_id: "e1",
          control_id: "CTRL-SEC-001",
          finding_id: null,
          requested_by: "oidc:a#1",
          approver_id: "oidc:b#2",
          reason: "Active",
          expires_at: "2026-12-10T12:00:00Z",
          status: "approved",
          evidence_ref: "sha256:" + "a".repeat(64),
          effective: true
        },
        {
          request_id: "e2",
          control_id: "CTRL-SEC-001",
          finding_id: null,
          requested_by: "oidc:a#1",
          approver_id: "oidc:b#2",
          reason: "Expiring soon",
          expires_at: "2026-12-04T12:00:00Z",
          status: "approved",
          evidence_ref: "sha256:" + "a".repeat(64),
          effective: true
        },
        {
          request_id: "e3",
          control_id: "CTRL-SEC-001",
          finding_id: null,
          requested_by: "oidc:a#1",
          approver_id: null,
          reason: "Expired",
          expires_at: "2026-12-01T12:00:00Z",
          status: "expired",
          evidence_ref: "sha256:" + "a".repeat(64),
          effective: false
        }
      ],
      now
    );
    expect(buckets[0]?.items).toHaveLength(1);
    expect(buckets[1]?.items).toHaveLength(1);
    expect(buckets[2]?.items).toHaveLength(1);
  });

  it("validates webview messages and dispatches actions", async () => {
    const posted: ExtensionToWebviewMessage[] = [];
    const exported: string[] = [];
    const opened: string[] = [];

    const deps: WebviewActionDeps = {
      verifyEvidenceBundle: (bundleId) =>
        Promise.resolve({
          type: "bundleVerified",
          verification: {
            bundle_id: bundleId,
            valid: true,
            sha256: "a".repeat(64),
            verified_stages: ["requirements", "release"],
            errors: [],
            verified_at: "2026-12-03T12:00:00Z"
          }
        }),
      exportTextFile: (name) => {
        exported.push(name);
        return Promise.resolve();
      },
      notifyInfo: () => undefined,
      openFile: (filePath) => {
        opened.push(filePath);
        return Promise.resolve();
      }
    };

    expect(
      await dispatchWebviewMessage(
        { type: "verifyEvidenceBundle", bundleId: "bnd-1" },
        (m) => posted.push(m),
        deps
      )
    ).toBe(true);
    expect(posted[0]?.type).toBe("bundleVerified");

    expect(
      await dispatchWebviewMessage({ type: "exportCsv", content: "a,b" }, () => undefined, deps)
    ).toBe(true);
    expect(exported).toContain("traceability-matrix.csv");

    expect(
      await dispatchWebviewMessage({ type: "openFile", path: "src/app.ts", line: 1 }, () => undefined, deps)
    ).toBe(true);
    expect(opened).toContain("src/app.ts");

    expect(await dispatchWebviewMessage({ type: "unknown" }, () => undefined, deps)).toBe(false);
  });

  it("enforces strict CSP with nonce and no remote scripts in webview HTML", () => {
    const nonce = generateCspNonce();
    const html = buildWebviewHtml({
      title: "Go / No-Go Report",
      kind: "goNoGo",
      cspSource: "vscode-webview://test",
      scriptUri: "vscode-webview://test/dist/webview/webview.js",
      nonce
    });

    expect(html).toContain(`default-src 'none'`);
    expect(html).toContain(`script-src 'nonce-${nonce}'`);
    expect(html).toContain(`style-src vscode-webview://test 'nonce-${nonce}'`);
    expect(html).not.toContain("unsafe-inline");
    expect(html).not.toMatch(/https?:\/\/.*<script/i);
  });
});
