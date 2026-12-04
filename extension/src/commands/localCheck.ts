/** User-initiated file check through the local deterministic engine. @req REQ-017 */
import * as vscode from "vscode";
import { EngineClient } from "../client/engineClient.js";
import { setLocalDiagnostics } from "../diagnostics/diagnostics.js";
import { AUTHORITY_LABELS, localStatusText } from "../gates/authority.js";

export async function checkCurrentFile(
  diagnostics: vscode.DiagnosticCollection,
  statusBar: vscode.StatusBarItem
): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    return;
  }

  const editor = vscode.window.activeTextEditor;
  if (editor === undefined || editor.document.uri.scheme !== "file") {
    await vscode.window.showWarningMessage("Open a saved workspace file before running the SDLC check.");
    return;
  }
  const workspaceFolder = vscode.workspace.getWorkspaceFolder(editor.document.uri);
  if (workspaceFolder === undefined) {
    await vscode.window.showWarningMessage("The current file is outside the SDLC workspace.");
    return;
  }
  if (editor.document.isDirty) {
    await vscode.window.showWarningMessage("Save the current file before running the local SDLC check.");
    return;
  }

  const configuration = vscode.workspace.getConfiguration("council-sdlc", workspaceFolder.uri);
  const executable = configuration.get<string>("enginePath", "sdlc");
  const baseRef = configuration.get<string>("baseRef", "HEAD");
  const headRef = configuration.get<string>("headRef", "HEAD");
  if (executable.trim().length === 0 || baseRef.trim().length === 0 || headRef.trim().length === 0) {
    await vscode.window.showErrorMessage("SDLC engine path and Git refs must not be empty.");
    return;
  }

  statusBar.text = "SDLC (local, advisory): RUNNING";
  statusBar.tooltip = `${AUTHORITY_LABELS.advisory} — local file scan`;
  statusBar.show();
  try {
    const report = await new EngineClient(executable).checkFile(
      editor.document.uri.fsPath,
      workspaceFolder.uri.fsPath,
      baseRef,
      headRef
    );
    setLocalDiagnostics(diagnostics, editor.document.uri, workspaceFolder.uri.fsPath, report);
    statusBar.text = localStatusText(report.findings, report.decision);
    statusBar.tooltip = `${AUTHORITY_LABELS.advisory} — run ${report.runId}`;
  } catch (error) {
    diagnostics.delete(editor.document.uri);
    statusBar.text = "SDLC (local, advisory): ERROR";
    statusBar.tooltip = `${AUTHORITY_LABELS.advisory} — no decision`;
    const message = error instanceof Error ? error.message : "Unexpected local engine error";
    await vscode.window.showErrorMessage(`SDLC local check failed: ${message}`);
  }
}