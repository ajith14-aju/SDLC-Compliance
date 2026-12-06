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
    const r = state.report;
    const v = state.verification;

    const statusClass = (status: string): string => {
      if (status === "pass") return "status-pass";
      if (status === "warn") return "status-warn";
      if (status === "block") return "status-block";
      return "status-info";
    };

    const stagesRows = (r?.stages ?? [])
      .map(
        (s) =>
          `<tr>
            <td><strong>${escapeText(s.stage)}</strong></td>
            <td><span class="${statusClass(s.status)}">${escapeText(s.status.toUpperCase())}</span></td>
            <td>${String(s.findings_count)}</td>
            <td>${escapeText(s.summary)}</td>
          </tr>`
      )
      .join("");

    const blackboardRows = (r?.blackboard_log ?? [])
      .map(
        (entry) =>
          `<tr>
            <td><code>${escapeText(entry.timestamp)}</code></td>
            <td>${escapeText(entry.stage)}</td>
            <td><code>${escapeText(entry.source)}</code></td>
            <td>${escapeText(entry.summary)}</td>
          </tr>`
      )
      .join("");

    const findingRows = (r?.findings ?? [])
      .map((f) => {
        const line = (f.range?.start.line ?? 0) + 1;
        const fileCell = f.file
          ? `<a href="#" class="open-file" data-path="${escapeText(f.file)}" data-line="${String(line)}">${escapeText(f.file)}:${String(line)}</a>`
          : "-";
        return `<tr>
          <td><code>${escapeText(f.control_id)}</code></td>
          <td>${escapeText(f.stage)}</td>
          <td><strong>${escapeText(f.gate_action)}</strong></td>
          <td>${escapeText(f.severity)}</td>
          <td>${fileCell}</td>
          <td>${escapeText(f.message)}</td>
          <td><code class="mono-wrap">${escapeText(f.evidence_ref.slice(0, 22))}…</code></td>
        </tr>`;
      })
      .join("");

    const exceptionRows = (r?.exceptions ?? [])
      .map(
        (e) =>
          `<tr>
            <td><code>${escapeText(e.control_id ?? e.request_id)}</code></td>
            <td>${escapeText(e.status)}</td>
            <td>${escapeText(e.requested_by)}</td>
            <td>${escapeText(e.approver_id ?? "pending")}</td>
            <td>${escapeText(e.expires_at)}</td>
            <td>${escapeText(e.reason)}</td>
          </tr>`
      )
      .join("");

    const egressRows = (r?.egress_audit_log ?? [])
      .map(
        (g) =>
          `<tr>
            <td><code>${escapeText(g.timestamp)}</code></td>
            <td><code>${escapeText(g.request_id)}</code></td>
            <td>${escapeText(g.consumer)}</td>
            <td><span class="${g.allowed ? "status-pass" : "status-block"}">${g.allowed ? "ALLOWED" : "BLOCKED"}</span></td>
            <td><code>${escapeText(g.reason_code)}</code></td>
          </tr>`
      )
      .join("");

    root.innerHTML = `
      <div class="card">
        <div class="readonly-banner">READ-ONLY • TAMPER-EVIDENT AUDIT RECORD (RFC 8785 + SHA-256 + Ed25519)</div>
        <h1>Independent Audit Compliance Report: ${escapeText(b.bundle_id)}</h1>
        <p>
          <strong>Engagement:</strong> ${escapeText(b.engagement_id)}
          ${r ? ` | <strong>Release:</strong> ${escapeText(r.release ?? "current")} | <strong>Verdict:</strong> ${escapeText(r.decision.toUpperCase())} | <strong>Mode:</strong> ${escapeText(r.mode)} (${escapeText(r.authority.toUpperCase())})` : ""}
        </p>
        <p><strong>Generated At:</strong> <code>${escapeText(b.created_at)}</code> | <strong>Stages Covered:</strong> ${String(b.stage_count)}</p>
        <p><strong>SHA-256 Digest:</strong> <code class="mono-wrap">${escapeText(b.sha256)}</code></p>
        <p><strong>Ed25519 Signature:</strong> <code class="mono-wrap">${escapeText(b.signature)}</code></p>
        ${r ? `<p><strong>Signer Public Key (Ed25519, Base64):</strong> <code class="mono-wrap">${escapeText(r.public_key_b64)}</code></p>` : ""}
        <div class="toolbar">
          <vscode-button id="verifyBtn" tabindex="0">Verify Cryptographic Signature</vscode-button>
          ${r ? `<vscode-button id="exportSignedJson" appearance="secondary" tabindex="0">Export Signed Bundle (.json)</vscode-button>` : ""}
          ${r ? `<vscode-button id="exportAuditMd" appearance="secondary" tabindex="0">Export Audit Report (.md)</vscode-button>` : ""}
          <vscode-button id="exportAuditPdf" appearance="secondary" tabindex="0">Print / Save PDF</vscode-button>
        </div>
        ${
          v
            ? `<p role="status"><strong>Verification Status:</strong> <span class="${v.valid ? "status-pass" : "status-block"}">${
                v.valid ? "VERIFIED (Ed25519 + SHA-256 match canonical bytes)" : `FAILED (${escapeText(v.errors.join("; "))})`
              }</span> — Verified Stages: ${escapeText(v.verified_stages.join(", "))}</p>`
            : ""
        }
      </div>
      ${
        r
          ? `
      <div class="card">
        <h2>7-Stage SDLC Evidence Matrix (${String(r.stages.length)})</h2>
        <table>
          <thead><tr><th>Stage</th><th>Status</th><th>Findings</th><th>Summary</th></tr></thead>
          <tbody>${stagesRows || "<tr><td colspan='4'>No stages recorded</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Council & Blackboard Execution Log (${String(r.blackboard_log.length)})</h2>
        <table>
          <thead><tr><th>Timestamp</th><th>Stage</th><th>Source</th><th>Recorded Decision / Summary</th></tr></thead>
          <tbody>${blackboardRows || "<tr><td colspan='4'>No blackboard entries recorded</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Governance Findings Register (${String(r.findings.length)})</h2>
        <table>
          <thead><tr><th>Control</th><th>Stage</th><th>Action</th><th>Severity</th><th>File</th><th>Message</th><th>Evidence Ref</th></tr></thead>
          <tbody>${findingRows || "<tr><td colspan='7'>No findings recorded</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Policy Exceptions & Independent Approvals (${String(r.exceptions.length)})</h2>
        <table>
          <thead><tr><th>Control / Request</th><th>Status</th><th>Requested By</th><th>Approver</th><th>Expires</th><th>Reason</th></tr></thead>
          <tbody>${exceptionRows || "<tr><td colspan='6'>No exceptions recorded</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <h2>Privacy Egress Gate Audit Trail (${String(r.egress_audit_log.length)})</h2>
        <table>
          <thead><tr><th>Timestamp</th><th>Request ID</th><th>Consumer</th><th>Decision</th><th>Reason Code</th></tr></thead>
          <tbody>${egressRows || "<tr><td colspan='5'>No third-party egress attempts recorded (100% local execution)</td></tr>"}</tbody>
        </table>
      </div>
      <div class="card">
        <details>
          <summary><strong>Inspect Signed RFC 8785 Canonical JSON (Exact Hashed Bytes — Read-Only)</strong></summary>
          <pre class="canonical-json">${escapeText(r.canonical_json)}</pre>
        </details>
      </div>
      `
          : ""
      }
    `;

    document.getElementById("verifyBtn")?.addEventListener("click", () => {
      vscodeApi.postMessage({ type: "verifyEvidenceBundle", bundleId: b.bundle_id });
    });
    document.getElementById("exportSignedJson")?.addEventListener("click", () => {
      if (!r) return;
      const envelope = JSON.stringify(
        {
          verification_instructions:
            "Compute SHA-256 over the exact UTF-8 bytes of canonical_json and verify Ed25519 signature using public_key_b64.",
          bundle_id: r.bundle_id,
          sha256: r.sha256,
          signature: r.signature,
          public_key_b64: r.public_key_b64,
          canonical_json: r.canonical_json
        },
        null,
        2
      );
      vscodeApi.postMessage({
        type: "exportJson",
        fileName: `${r.bundle_id}.signed.json`,
        content: envelope
      });
    });
    document.getElementById("exportAuditMd")?.addEventListener("click", () => {
      if (!r) return;
      const stageMd = r.stages
        .map((s) => `| ${s.stage} | ${s.status.toUpperCase()} | ${String(s.findings_count)} | ${s.summary} |`)
        .join("\n");
      const bbMd = r.blackboard_log
        .map((e) => `- \`${e.timestamp}\` **[${e.stage} / ${e.source}]** ${e.summary}`)
        .join("\n");
      const fMd = r.findings
        .map((f) => `- **${f.control_id}** (${f.gate_action}/${f.severity}) \`${f.file ?? "-"}\`: ${f.message} (\`${f.evidence_ref}\`)`)
        .join("\n");
      const md = [
        `# Independent Audit Compliance Report: ${r.bundle_id}`,
        `- **Engagement:** ${r.engagement_id}`,
        `- **Release:** ${r.release ?? "current"}`,
        `- **Verdict:** ${r.decision.toUpperCase()} (${r.mode} / ${r.authority})`,
        `- **SHA-256:** \`${r.sha256}\``,
        `- **Ed25519 Signature:** \`${r.signature}\``,
        `- **Signer Public Key (Base64):** \`${r.public_key_b64}\``,
        "",
        "## 7-Stage SDLC Evidence Matrix",
        "| Stage | Status | Findings | Summary |",
        "| --- | --- | --- | --- |",
        stageMd,
        "",
        "## Council & Blackboard Execution Log",
        bbMd || "No blackboard entries recorded.",
        "",
        `## Governance Findings (${String(r.findings.length)})`,
        fMd || "No findings recorded."
      ].join("\n");
      vscodeApi.postMessage({
        type: "exportMarkdown",
        fileName: `${r.bundle_id}-audit-report.md`,
        content: md
      });
    });
    document.getElementById("exportAuditPdf")?.addEventListener("click", () => {
      vscodeApi.postMessage({ type: "exportPdf", htmlTitle: `Audit-Report-${b.bundle_id}` });
    });
    root.querySelectorAll(".open-file").forEach((el) => {
      el.addEventListener("click", (ev) => {
        ev.preventDefault();
        const target = ev.currentTarget as HTMLElement;
        const filePath = target.dataset.path;
        const line = Number(target.dataset.line ?? "1");
        if (filePath) {
          vscodeApi.postMessage({ type: "openFile", path: filePath, line });
        }
      });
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
