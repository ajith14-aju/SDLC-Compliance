/** Explain the Model B and editor-agent privacy boundary on first trusted use. @req REQ-023 */
import * as vscode from "vscode";
import { shouldShowPrivacyNotice } from "./privacyNoticeState.js";

export const PRIVACY_NOTICE_KEY = "privacyNotice.acknowledged";

export async function showPrivacyNotice(context: vscode.ExtensionContext): Promise<void> {
  const isAcknowledged = context.globalState.get<boolean>(PRIVACY_NOTICE_KEY, false);
  if (!shouldShowPrivacyNotice(vscode.workspace.isTrusted, isAcknowledged)) {
    return;
  }
  const choice = await vscode.window.showWarningMessage(
    "Privacy boundary: Model B's zero-retention claim applies to the managed host only and has not been independently audited. " +
      "It does not cover editor-side agents such as Copilot, Claude Code, or other extensions. " +
      "Sensitive or uncertain data is kept on local/private models; third-party payloads are minimized and redacted.",
    { modal: true },
    "Understood",
    "Read privacy details"
  );
  if (choice === "Understood") {
    await context.globalState.update(PRIVACY_NOTICE_KEY, true);
  } else if (choice === "Read privacy details") {
    const document = await vscode.workspace.openTextDocument(
      vscode.Uri.joinPath(context.extensionUri, "README.md")
    );
    await vscode.window.showTextDocument(document, { preview: true });
  }
}
