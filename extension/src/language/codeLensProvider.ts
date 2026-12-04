/** CodeLens provider for @req traceability markers and markdown requirements. @req REQ-005 @req REQ-017 */
import * as vscode from "vscode";
import { extractCodeLensesFromText } from "./specs.js";

export class SdlcCodeLensProvider implements vscode.CodeLensProvider {
  private readonly emitter = new vscode.EventEmitter<void>();
  public readonly onDidChangeCodeLenses = this.emitter.event;
  private gateLabel = "pass";

  setGateLabel(label: string): void {
    this.gateLabel = label;
    this.emitter.fire();
  }

  provideCodeLenses(document: vscode.TextDocument): vscode.CodeLens[] {
    const isReqDoc =
      document.languageId === "markdown" &&
      /(?:^|[/\\])docs[/\\]requirements[/\\]REQ-[0-9]{3}\.md$/i.test(document.uri.fsPath);
    const specs = extractCodeLensesFromText(document.getText(), isReqDoc, this.gateLabel);
    return specs.map(
      (s) =>
        new vscode.CodeLens(new vscode.Range(s.line, 0, s.line, 0), {
          title: s.title,
          command: s.command,
          arguments: [...s.arguments]
        })
    );
  }
}
