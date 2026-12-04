/** Hover provider showing control ID, framework clause, severity, enforcement, and evidence. @req REQ-017 */
import * as vscode from "vscode";
import { controlExplanationUri, type SdlcDiagnosticsManager } from "../diagnostics/manager.js";
import { readSdlcSettings } from "../config/settings.js";

export class SdlcHoverProvider implements vscode.HoverProvider {
  constructor(private readonly manager: SdlcDiagnosticsManager) {}

  provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.Hover | undefined {
    const diagnostics = this.manager.collection.get(document.uri) ?? [];
    const hit = diagnostics.find((d) => d.range.contains(position));
    if (!hit) {
      return undefined;
    }

    const metaList = this.manager.getMetadataForUri(document.uri);
    const controlId =
      typeof hit.code === "object"
        ? String(hit.code.value)
        : hit.code !== undefined
          ? String(hit.code)
          : "CTRL-SEC-001";
    const meta = metaList.find((m) => m.controlId === controlId && m.message === hit.message);

    const settings = readSdlcSettings();
    const docUrl = controlExplanationUri(controlId, settings.engineUrl).toString();
    const md = new vscode.MarkdownString();
    md.isTrusted = true;
    md.appendMarkdown(`### SDLC Governance: \`${controlId}\`\n`);
    md.appendMarkdown(`- **Framework Clause:** \`${meta?.frameworkClause ?? "SDLC-POLICY"}\`\n`);
    md.appendMarkdown(`- **Severity:** ${meta?.severity ?? "warning"}\n`);
    md.appendMarkdown(`- **Enforcement:** **${meta?.gateAction ?? "Warn"}**\n`);
    md.appendMarkdown(
      `- **Evidence:** \`${meta?.evidenceRef ?? "local"}\` ([Control Docs](${docUrl}))\n`
    );
    return new vscode.Hover(md, hit.range);
  }
}
