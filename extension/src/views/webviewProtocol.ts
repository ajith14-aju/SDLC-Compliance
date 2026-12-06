/** Typed webview message schemas, strict CSP HTML builder, and state types. @req REQ-017 */
import { randomBytes } from "node:crypto";
import type { components } from "../client/schema.js";

export type WebviewKind = "goNoGo" | "traceability" | "evidenceBundle" | "catalogBrowser";

export interface TraceabilityMatrixRow {
  readonly reqId: string;
  readonly title: string;
  readonly design: string;
  readonly code: string;
  readonly test: string;
  readonly scan: string;
  readonly release: string;
  readonly locator: string;
}

export interface CatalogControlSummary {
  readonly controlId: string;
  readonly title: string;
  readonly action: string;
  readonly passed: boolean;
}

export type WebviewStatePayload =
  | { readonly kind: "goNoGo"; readonly report: components["schemas"]["GoNoGoReportResponse"] }
  | { readonly kind: "traceability"; readonly rows: readonly TraceabilityMatrixRow[] }
  | {
      readonly kind: "evidenceBundle";
      readonly bundle: components["schemas"]["EvidenceBundleCreateResponse"];
      readonly report?: components["schemas"]["EvidenceBundleReportResponse"];
      readonly verification?: components["schemas"]["EvidenceBundleVerifyResponse"];
    }
  | {
      readonly kind: "catalogBrowser";
      readonly catalogVersion: string;
      readonly controls: readonly CatalogControlSummary[];
    };

export type WebviewToExtensionMessage =
  | { readonly type: "ready" }
  | { readonly type: "exportMarkdown"; readonly content: string; readonly fileName?: string }
  | { readonly type: "exportJson"; readonly content: string; readonly fileName?: string }
  | { readonly type: "exportCsv"; readonly content: string }
  | { readonly type: "exportPdf"; readonly htmlTitle: string }
  | { readonly type: "verifyEvidenceBundle"; readonly bundleId: string }
  | { readonly type: "openFile"; readonly path: string; readonly line?: number };

export type ExtensionToWebviewMessage =
  | { readonly type: "state"; readonly payload: WebviewStatePayload }
  | {
      readonly type: "bundleVerified";
      readonly verification: components["schemas"]["EvidenceBundleVerifyResponse"];
    }
  | { readonly type: "error"; readonly message: string };

export function parseWebviewMessage(raw: unknown): WebviewToExtensionMessage | undefined {
  if (typeof raw !== "object" || raw === null) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  switch (obj.type) {
    case "ready":
      return { type: "ready" };
    case "exportMarkdown":
      return typeof obj.content === "string"
        ? {
            type: "exportMarkdown",
            content: obj.content,
            ...(typeof obj.fileName === "string" && obj.fileName.length > 0
              ? { fileName: obj.fileName }
              : {})
          }
        : undefined;
    case "exportJson":
      return typeof obj.content === "string"
        ? {
            type: "exportJson",
            content: obj.content,
            ...(typeof obj.fileName === "string" && obj.fileName.length > 0
              ? { fileName: obj.fileName }
              : {})
          }
        : undefined;
    case "exportCsv":
      return typeof obj.content === "string"
        ? { type: "exportCsv", content: obj.content }
        : undefined;
    case "exportPdf":
      return typeof obj.htmlTitle === "string"
        ? { type: "exportPdf", htmlTitle: obj.htmlTitle }
        : undefined;
    case "verifyEvidenceBundle":
      return typeof obj.bundleId === "string" && obj.bundleId.length > 0
        ? { type: "verifyEvidenceBundle", bundleId: obj.bundleId }
        : undefined;
    case "openFile":
      return typeof obj.path === "string" && obj.path.length > 0
        ? {
            type: "openFile",
            path: obj.path,
            ...(typeof obj.line === "number" ? { line: obj.line } : {})
          }
        : undefined;
    default:
      return undefined;
  }
}

export function generateCspNonce(): string {
  return randomBytes(16).toString("base64");
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function buildWebviewHtml(params: {
  readonly title: string;
  readonly kind: WebviewKind;
  readonly cspSource: string;
  readonly scriptUri: string;
  readonly nonce: string;
}): string {
  const csp = [
    "default-src 'none'",
    `img-src ${params.cspSource} data:`,
    `style-src ${params.cspSource} 'nonce-${params.nonce}'`,
    `script-src 'nonce-${params.nonce}'`
  ].join("; ");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="${csp}" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(params.title)}</title>
  <style nonce="${params.nonce}">
    :root {
      color-scheme: light dark;
    }
    body {
      font-family: var(--vscode-font-family);
      color: var(--vscode-foreground);
      background-color: var(--vscode-editor-background);
      padding: 16px;
      line-height: 1.5;
    }
    .toolbar {
      display: flex;
      gap: 8px;
      margin-bottom: 12px;
      flex-wrap: wrap;
    }
    .card {
      border: 1px solid var(--vscode-panel-border);
      padding: 12px;
      border-radius: 4px;
      margin-bottom: 12px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th, td {
      text-align: left;
      padding: 6px 8px;
      border-bottom: 1px solid var(--vscode-panel-border);
    }
    th button {
      background: transparent;
      color: inherit;
      border: none;
      font-weight: bold;
      cursor: pointer;
    }
    .readonly-banner {
      display: inline-block;
      font-size: 0.85em;
      font-weight: 600;
      letter-spacing: 0.04em;
      padding: 3px 8px;
      border-radius: 3px;
      border: 1px solid var(--vscode-panel-border);
      background: var(--vscode-badge-background);
      color: var(--vscode-badge-foreground);
      margin-bottom: 8px;
    }
    .mono-wrap {
      word-break: break-all;
      font-family: var(--vscode-editor-font-family);
      font-size: 0.9em;
    }
    .status-pass { font-weight: 600; color: var(--vscode-testing-iconPassed, #388a34); }
    .status-warn { font-weight: 600; color: var(--vscode-editorWarning-foreground, #cca700); }
    .status-block { font-weight: 600; color: var(--vscode-editorError-foreground, #f14c4c); }
    .status-info { font-weight: 600; color: var(--vscode-editorInfo-foreground, #3794ff); }
    pre.canonical-json {
      max-height: 280px;
      overflow: auto;
      padding: 10px;
      border: 1px solid var(--vscode-panel-border);
      border-radius: 4px;
      white-space: pre-wrap;
      word-break: break-all;
      font-size: 0.85em;
    }
    body.vscode-high-contrast .card,
    @media (forced-colors: active) {
      .card { border: 2px solid ButtonText; }
    }
  </style>
</head>
<body data-webview-kind="${escapeHtml(params.kind)}">
  <main id="app" role="main" aria-label="${escapeHtml(params.title)}">
    <p>Loading ${escapeHtml(params.title)}...</p>
  </main>
  <script type="module" nonce="${params.nonce}" src="${escapeHtml(params.scriptUri)}"></script>
</body>
</html>`;
}
