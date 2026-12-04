// @req REQ-017 @req REQ-023
import { readdirSync, readFileSync, statSync } from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { parseSarifFindings } from "../src/diagnostics/model.js";
import { buildWebviewHtml, generateCspNonce, parseWebviewMessage } from "../src/views/webviewProtocol.js";

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (full.endsWith(".ts") && !full.endsWith(".d.ts")) {
      out.push(full);
    }
  }
  return out;
}

describe("Extension security & red-team hardening", () => {
  it("contains no eval() or new Function() in extension/src", () => {
    const srcRoot = path.resolve(import.meta.dirname, "../src");
    const files = collectTsFiles(srcRoot);
    expect(files.length).toBeGreaterThan(5);

    for (const file of files) {
      const content = readFileSync(file, "utf8");
      expect(content).not.toMatch(/\beval\s*\(/);
      expect(content).not.toMatch(/\bnew\s+Function\s*\(/);
    }
  });

  it("rejects fake or malformed SARIF payloads", () => {
    expect(() => parseSarifFindings({ version: "1.0.0", runs: [] }, "fake.sarif")).toThrow();
    expect(() => parseSarifFindings("not-an-object", "fake.sarif")).toThrow();
  });

  it("validates webview messages and enforces strict CSP with nonce", () => {
    expect(parseWebviewMessage({ type: "openFile", path: "" })).toBeUndefined();
    expect(parseWebviewMessage({ type: "verifyEvidenceBundle", bundleId: "" })).toBeUndefined();
    expect(parseWebviewMessage({ type: "eval", code: "alert(1)" })).toBeUndefined();

    const nonce = generateCspNonce();
    const html = buildWebviewHtml({
      title: "Catalog <script>alert(1)</script>",
      kind: "catalogBrowser",
      cspSource: "vscode-webview://test",
      scriptUri: "vscode-webview://test/dist/webview/webview.js",
      nonce
    });
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain(`script-src 'nonce-${nonce}'`);
  });
});
