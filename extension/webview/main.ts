/** Vite + @vscode-elements/elements Webview UI. @req REQ-017 */
import "@vscode-elements/elements/dist/bundled.js";
import type {
  ExtensionToWebviewMessage,
  WebviewStatePayload,
  WebviewToExtensionMessage
} from "../src/views/webviewProtocol.js";

interface VsCodeApi {
  postMessage(msg: WebviewToExtensionMessage): void;
  getState(): WebviewStatePayload | undefined;
  setState(state: WebviewStatePayload): void;
}

declare function acquireVsCodeApi(): VsCodeApi;

const vscodeApi = acquireVsCodeApi();
const root = document.getElementById("app");
let sortAsc = true;

function escapeText(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function render(state: WebviewStatePayload): void {
  if (!root) {
    return;
  }

  if (state.kind === "goNoGo") {
    const r = state.report;
    const findingsRows = r.findings
      .map(
        (f) =>
          `<tr><td>${escapeText(f.control_id)}</td><td>${escapeText(f.gate_action)}</td><td>${escapeText(f.severity)}</td><td>${escapeText(f.message)}</td></tr>`
      )
      .join("");
    const exceptionsRows = r.exceptions
      .map(
        (e) =>
          `<tr><td>${escapeText(e.control_id ?? e.request_id)}</td><td>${escapeText(e.status)}</td><td>${escapeText(e.approver_id ?? "pending")}</td><td>${escapeText(e.reason)}</td></tr>`
      )
      .join("");
    root.innerHTML = `
      <div class="card">
        <h1>Go / No-Go: ${escapeText(r.release)} — ${escapeText(r.decision.toUpperCase())}</h1>
        <p><strong>Mode:</strong> ${escapeText(r.mode)} | <strong>Authority:</strong> ${escapeText(r.authority.toUpperCase())}</p>
        <p>${escapeText(r.summary)}</p>
        <div class="toolbar">
          <vscode-button id="exportMd" tabindex="0">Export Markdown</vscode-button>
          <vscode-button id="exportPdf" appearance="secondary" tabindex="0">Export PDF</vscode-button>
        </div>
      </div>
      <div class="card">
        <h2>Gate Findings (${String(r.findings.length)})</h2>
        <table>
          <thead><tr><th>Control</th><th>Action</th><th>Severity</th><th>Message</th></tr></thead>
          <tbody>${findingsRows || "<tr><td colspan='4'>No findings</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Waived Checks & Exceptions (${String(r.exceptions.length)})</h2>
        <table>
          <thead><tr><th>Control</th><th>Status</th><th>Approver</th><th>Reason</th></tr></thead>
          <tbody>${exceptionsRows || "<tr><td colspan='4'>No exceptions</td></tr>"}</tbody>
        </table>
      </div>
    `;
    document.getElementById("exportMd")?.addEventListener("click", () => {
      const findingLines = r.findings
        .map((f) => `- **${f.control_id}** (${f.gate_action} / ${f.severity}): ${f.message}`)
        .join("\n");
      const md = `# Go / No-Go (${r.release})\nDecision: ${r.decision}\nMode: ${r.mode} (${r.authority})\n\n${r.summary}\n\n## Gate Findings (${String(r.findings.length)})\n${findingLines || "No findings."}\n`;
      vscodeApi.postMessage({ type: "exportMarkdown", content: md });
    });
    document.getElementById("exportPdf")?.addEventListener("click", () => {
      vscodeApi.postMessage({ type: "exportPdf", htmlTitle: `Go-No-Go-${r.release}` });
    });
    return;
  }

  if (state.kind === "traceability") {
    const sorted = [...state.rows].sort((a, b) =>
      sortAsc ? a.reqId.localeCompare(b.reqId) : b.reqId.localeCompare(a.reqId)
    );
    const rowsHtml = sorted
      .map(
        (row) =>
          `<tr>
            <td><a href="#" class="open-file" data-path="${escapeText(row.locator)}">${escapeText(row.reqId)}</a></td>
            <td>${escapeText(row.title)}</td>
            <td>${escapeText(row.design)}</td>
            <td>${escapeText(row.code)}</td>
            <td>${escapeText(row.test)}</td>
            <td>${escapeText(row.scan)}</td>
            <td>${escapeText(row.release)}</td>
          </tr>`
      )
      .join("");
    root.innerHTML = `
      <div class="card">
        <h1>Traceability Matrix</h1>
        <div class="toolbar">
          <vscode-button id="exportCsv" tabindex="0">Export CSV</vscode-button>
          <vscode-button id="sortReq" appearance="secondary" tabindex="0">Sort REQ-ID</vscode-button>
        </div>
        <table>
          <thead><tr><th>REQ</th><th>Title</th><th>Design</th><th>Code</th><th>Test</th><th>Scan</th><th>Release</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
    document.getElementById("sortReq")?.addEventListener("click", () => {
      sortAsc = !sortAsc;
      render(state);
    });
    document.getElementById("exportCsv")?.addEventListener("click", () => {
      const csv = [
        "reqId,title,design,code,test,scan,release",
        ...sorted.map((x) =>
          [x.reqId, x.title, x.design, x.code, x.test, x.scan, x.release]
            .map((v) => `"${v.replaceAll('"', '""')}"`)
            .join(",")
        )
      ].join("\n");
      vscodeApi.postMessage({ type: "exportCsv", content: csv });
    });
    root.querySelectorAll(".open-file").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.preventDefault();
        const filePath = (ev.currentTarget as HTMLElement).dataset.path;
        if (filePath) {
          vscodeApi.postMessage({ type: "openFile", path: filePath, line: 1 });
        }
      });
    });
    return;
  }

  if (state.kind === "evidenceBundle") {
    const b = state.bundle;
    const v = state.verification;
    root.innerHTML = `
      <div class="card">
        <h1>Evidence Bundle: ${escapeText(b.bundle_id)}</h1>
        <p><strong>Engagement:</strong> ${escapeText(b.engagement_id)}</p>
        <p><strong>SHA-256:</strong> <code>${escapeText(b.sha256)}</code></p>
        <p><strong>Stages:</strong> ${String(b.stage_count)}</p>
        <div class="toolbar">
          <vscode-button id="verifyBtn" tabindex="0">Verify ledger</vscode-button>
        </div>
        ${
          v
            ? `<p role="status"><strong>Verification:</strong> ${
                v.valid ? "VERIFIED (Ed25519 + SHA-256)" : "FAILED"
              } — Stages: ${escapeText(v.verified_stages.join(", "))}</p>`
            : ""
        }
      </div>
    `;
    document.getElementById("verifyBtn")?.addEventListener("click", () => {
      vscodeApi.postMessage({ type: "verifyEvidenceBundle", bundleId: b.bundle_id });
    });
    return;
  }

  if (state.kind === "catalogBrowser") {
    const rows = state.controls
      .map(
        (c) =>
          `<tr><td><code>${escapeText(c.controlId)}</code></td><td>${escapeText(c.title)}</td><td>${escapeText(c.action)}</td><td>${c.passed ? "PASS" : "FAIL"}</td></tr>`
      )
      .join("");
    root.innerHTML = `
      <div class="card">
        <h1>Control Catalog (Read-Only) — v${escapeText(state.catalogVersion)}</h1>
        <p>Catalog edits are governed by pull requests and OPA policy checks.</p>
        <table>
          <thead><tr><th>Control ID</th><th>Title</th><th>Action</th><th>Status</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `;
  }
}

window.addEventListener("message", (event: MessageEvent<ExtensionToWebviewMessage>) => {
  const msg = event.data;
  if (msg.type === "state") {
    vscodeApi.setState(msg.payload);
    render(msg.payload);
  } else if (msg.type === "bundleVerified") {
    const prev = vscodeApi.getState();
    if (prev?.kind === "evidenceBundle") {
      const next: WebviewStatePayload = { ...prev, verification: msg.verification };
      vscodeApi.setState(next);
      render(next);
    }
  }
});

const restored = vscodeApi.getState();
if (restored) {
  render(restored);
}
vscodeApi.postMessage({ type: "ready" });
