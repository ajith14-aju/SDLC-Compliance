/** Pure typed webview message dispatcher (no vscode dependency). @req REQ-017 */
import {
  parseWebviewMessage,
  type ExtensionToWebviewMessage,
  type WebviewToExtensionMessage
} from "./webviewProtocol.js";

export interface WebviewActionDeps {
  verifyEvidenceBundle(bundleId: string): Promise<ExtensionToWebviewMessage>;
  exportTextFile(defaultName: string, content: string): Promise<void>;
  notifyInfo(message: string): void;
  openFile(filePath: string, line?: number): Promise<void>;
}

export async function dispatchWebviewMessage(
  raw: unknown,
  postMessage: (msg: ExtensionToWebviewMessage) => void,
  deps: WebviewActionDeps,
  onReady?: () => void
): Promise<boolean> {
  const msg: WebviewToExtensionMessage | undefined = parseWebviewMessage(raw);
  if (!msg) {
    return false;
  }

  switch (msg.type) {
    case "ready":
      onReady?.();
      return true;
    case "exportMarkdown":
      await deps.exportTextFile(msg.fileName ?? "go-no-go-report.md", msg.content);
      return true;
    case "exportJson":
      await deps.exportTextFile(msg.fileName ?? "evidence-bundle.signed.json", msg.content);
      return true;
    case "exportCsv":
      await deps.exportTextFile("traceability-matrix.csv", msg.content);
      return true;
    case "exportPdf":
      deps.notifyInfo(`Use VS Code Print/Save as PDF for ${msg.htmlTitle} or export Markdown.`);
      return true;
    case "verifyEvidenceBundle": {
      const result = await deps.verifyEvidenceBundle(msg.bundleId);
      postMessage(result);
      return true;
    }
    case "openFile":
      await deps.openFile(msg.path, msg.line);
      return true;
  }
}
