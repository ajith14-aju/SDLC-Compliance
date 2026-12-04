/** Quick fixes and governance actions for inline SDLC diagnostics. @req REQ-017 */
import * as vscode from "vscode";
import { SDLC_DIAGNOSTIC_SOURCE, type SdlcDiagnosticsManager } from "../diagnostics/manager.js";
import { buildSuggestedFixSpec } from "./specs.js";

function extractControlIdFromDiagnostic(diag: vscode.Diagnostic): string {
  if (typeof diag.code === "string" || typeof diag.code === "number") {
    return String(diag.code);
  }
  if (diag.code !== undefined) {
    return String(diag.code.value);
  }
  return "CTRL-SEC-001";
}

export class SdlcCodeActionProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(private readonly manager: SdlcDiagnosticsManager) {}

  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const sdlcDiagnostics = context.diagnostics.filter(
      (d) => d.source === SDLC_DIAGNOSTIC_SOURCE || d.source?.startsWith("SDLC Council")
    );
    if (sdlcDiagnostics.length === 0) {
      return [];
    }

    const actions: vscode.CodeAction[] = [];
    const metaList = this.manager.getMetadataForUri(document.uri);

    for (const diag of sdlcDiagnostics) {
      const controlId = extractControlIdFromDiagnostic(diag);
      const matchedMeta = metaList.find(
        (m) => m.controlId === controlId && m.message === diag.message
      );

      // 1. Apply suggested fix (WorkspaceEdit with diff preview confirmation)
      const fixSpec = buildSuggestedFixSpec(
        controlId,
        diag.range.start.line,
        matchedMeta?.remediationHint
      );
      if (fixSpec !== undefined) {
        const fixAction = new vscode.CodeAction(fixSpec.title, vscode.CodeActionKind.QuickFix);
        fixAction.diagnostics = [diag];
        const edit = new vscode.WorkspaceEdit();
        edit.insert(
          document.uri,
          new vscode.Position(fixSpec.line, fixSpec.character),
          fixSpec.insertText,
          {
            needsConfirmation: fixSpec.needsConfirmation,
            label: fixSpec.title
          }
        );
        fixAction.edit = edit;
        actions.push(fixAction);
      }

      // 2. Mark as false positive
      const fpAction = new vscode.CodeAction(
        `Mark ${controlId} as false positive`,
        vscode.CodeActionKind.QuickFix
      );
      fpAction.diagnostics = [diag];
      fpAction.command = {
        command: "council-sdlc.markFalsePositive",
        title: "Mark as false positive",
        arguments: [matchedMeta?.findingId ?? controlId, controlId]
      };
      actions.push(fpAction);

      // 3. Request exception for this finding
      const excAction = new vscode.CodeAction(
        `Request exception for ${controlId}`,
        vscode.CodeActionKind.QuickFix
      );
      excAction.diagnostics = [diag];
      excAction.command = {
        command: "council-sdlc.requestException",
        title: "Request exception for this finding",
        arguments: [controlId]
      };
      actions.push(excAction);

      // 4. Explain this finding (@sdlc /explain)
      const explainAction = new vscode.CodeAction(
        `Explain this finding (${controlId})`,
        vscode.CodeActionKind.QuickFix
      );
      explainAction.diagnostics = [diag];
      explainAction.command = {
        command: "council-sdlc.explainFinding",
        title: "Explain this finding",
        arguments: [controlId]
      };
      actions.push(explainAction);
    }

    return actions;
  }
}
