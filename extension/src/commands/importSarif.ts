/** Offline SARIF import into workspace diagnostics. @req REQ-017 */
import * as vscode from "vscode";
import { parseImportedSarif, setImportedSarifDiagnostics } from "../diagnostics/diagnostics.js";
import { AUTHORITY_LABELS } from "../gates/authority.js";

const MAX_SARIF_BYTES = 5 * 1024 * 1024;

export async function importSarif(diagnostics: vscode.DiagnosticCollection): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    return;
  }

  const [file] =
    (await vscode.window.showOpenDialog({
      canSelectMany: false,
      openLabel: "Import SARIF",
      filters: { "SARIF reports": ["sarif", "json"] }
    })) ?? [];
  if (file === undefined) {
    return;
  }

  try {
    if (file.scheme !== "file") {
      throw new Error("Import a local SARIF file while offline.");
    }
    const stat = await vscode.workspace.fs.stat(file);
    if (stat.size > MAX_SARIF_BYTES) {
      throw new Error("SARIF file exceeds the 5 MB import limit");
    }
    const contents = await vscode.workspace.fs.readFile(file);
    let report: unknown;
    try {
      report = JSON.parse(new TextDecoder().decode(contents));
    } catch {
      throw new Error("The selected file is not valid JSON");
    }
    const findings = parseImportedSarif(report, file.fsPath);
    const imported = setImportedSarifDiagnostics(diagnostics, findings);
    await vscode.window.showInformationMessage(
      `${AUTHORITY_LABELS.advisory} — imported ${String(imported)} SARIF finding(s)`
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected SARIF import error";
    await vscode.window.showErrorMessage(`SARIF import failed: ${message}`);
  }
}