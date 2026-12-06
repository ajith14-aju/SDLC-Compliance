/** Webview panel manager with state restoration, strict CSP, and typed messaging. @req REQ-017 */
import * as path from "node:path";
import * as vscode from "vscode";
import type { AuthService } from "../auth/authService.js";
import type { TypedEngineService } from "../client/typedEngineService.js";
import { readSdlcSettings } from "../config/settings.js";
import type { EngineLifecycleManager } from "../engine/lifecycle.js";
import { handleApiError } from "../errors/problemHandler.js";
import { UI_STRINGS } from "../l10n/strings.js";
import {
  buildWebviewHtml,
  generateCspNonce,
  type ExtensionToWebviewMessage,
  type TraceabilityMatrixRow,
  type WebviewKind,
  type WebviewStatePayload
} from "./webviewProtocol.js";
import { dispatchWebviewMessage, type WebviewActionDeps } from "./webviewDispatcher.js";

export { dispatchWebviewMessage, type WebviewActionDeps };

export class SdlcWebviewManager {
  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly engineService: TypedEngineService,
    private readonly authService: AuthService,
    private readonly lifecycle: EngineLifecycleManager,
    private readonly output: vscode.OutputChannel
  ) {}

  registerSerializers(): void {
    const kinds: readonly WebviewKind[] = [
      "goNoGo",
      "traceability",
      "evidenceBundle",
      "catalogBrowser"
    ];
    for (const kind of kinds) {
      this.context.subscriptions.push(
        vscode.window.registerWebviewPanelSerializer(`councilSdlc.${kind}`, {
          deserializeWebviewPanel: (panel, state) => {
            this.bindPanel(panel, kind, async () =>
              state && typeof state === "object"
                ? (state as WebviewStatePayload)
                : this.loadPayload(kind)
            );
            return Promise.resolve();
          }
        })
      );
    }
  }

  open(kind: WebviewKind, options?: { readonly bundleId?: string }): void {
    const titles: Record<WebviewKind, string> = {
      goNoGo: UI_STRINGS.webviews.goNoGoTitle,
      traceability: UI_STRINGS.webviews.traceabilityTitle,
      evidenceBundle: options?.bundleId
        ? `Audit Compliance Report (${options.bundleId})`
        : UI_STRINGS.webviews.evidenceBundleTitle,
      catalogBrowser: UI_STRINGS.webviews.catalogBrowserTitle
    };
    const panel = vscode.window.createWebviewPanel(
      `councilSdlc.${kind}`,
      titles[kind],
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        localResourceRoots: [vscode.Uri.joinPath(this.context.extensionUri, "dist", "webview")]
      }
    );
    this.bindPanel(panel, kind, () => this.loadPayload(kind, options));
  }

  private bindPanel(
    panel: vscode.WebviewPanel,
    kind: WebviewKind,
    loadState: () => Promise<WebviewStatePayload>
  ): void {
    const nonce = generateCspNonce();
    const scriptUri = panel.webview
      .asWebviewUri(vscode.Uri.joinPath(this.context.extensionUri, "dist", "webview", "webview.js"))
      .toString();

    panel.webview.html = buildWebviewHtml({
      title: panel.title,
      kind,
      cspSource: panel.webview.cspSource,
      scriptUri,
      nonce
    });

    const post = (m: ExtensionToWebviewMessage): void => {
      void panel.webview.postMessage(m);
    };

    const deps: WebviewActionDeps = {
      verifyEvidenceBundle: async (bundleId) => {
        const settings = readSdlcSettings();
        const auth = await this.authService.resolveAuth(settings);
        const verification = await this.engineService.verifyEvidenceBundle(settings, auth, bundleId);
        return { type: "bundleVerified", verification };
      },
      exportTextFile: async (defaultName, content) => {
        const uri = await vscode.window.showSaveDialog({ defaultUri: vscode.Uri.file(defaultName) });
        if (uri) {
          await vscode.workspace.fs.writeFile(uri, Buffer.from(content, "utf8"));
          void vscode.window.showInformationMessage(`Exported ${path.basename(uri.fsPath)}`);
        }
      },
      notifyInfo: (message) => {
        void vscode.window.showInformationMessage(message);
      },
      openFile: async (filePath, line = 1) => {
        const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
        if (!root) {
          return;
        }
        const resolvedRoot = path.resolve(root);
        const abs = path.isAbsolute(filePath)
          ? path.resolve(filePath)
          : path.resolve(resolvedRoot, filePath);
        const rel = path.relative(resolvedRoot, abs);
        if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
          void vscode.window.showWarningMessage("Blocked attempt to open file outside workspace.");
          return;
        }
        const doc = await vscode.workspace.openTextDocument(abs);
        const pos = new vscode.Position(Math.max(0, line - 1), 0);
        await vscode.window.showTextDocument(doc, { selection: new vscode.Range(pos, pos) });
      }
    };

    this.context.subscriptions.push(
      panel.webview.onDidReceiveMessage((raw) => {
        void dispatchWebviewMessage(raw, post, deps, () => {
          void loadState()
            .then((payload) => {
              post({ type: "state", payload });
            })
            .catch((err: unknown) => {
              handleApiError(err, this.output);
            });
        });
      })
    );
  }

  private async loadPayload(
    kind: WebviewKind,
    options?: { readonly bundleId?: string }
  ): Promise<WebviewStatePayload> {
    const settings = readSdlcSettings();
    const auth = await this.authService.resolveAuth(settings);
    switch (kind) {
      case "goNoGo": {
        const report = await this.engineService.getGoNoGoReport(settings, auth, "current");
        return { kind: "goNoGo", report };
      }
      case "traceability": {
        const reqs = await this.engineService.listRequirements(settings, auth);
        const rows: TraceabilityMatrixRow[] = [];
        for (const req of reqs.items.slice(0, 25)) {
          const chain = await this.engineService.getTraceability(settings, auth, req.id);
          rows.push({
            reqId: req.id,
            title: req.title,
            design: chain.forward.filter((n) => n.kind === "design").map((n) => n.id).join(", ") || "-",
            code: chain.forward.filter((n) => n.kind === "code").map((n) => n.id).join(", ") || "-",
            test: chain.forward.filter((n) => n.kind === "test").map((n) => n.id).join(", ") || "-",
            scan: chain.forward.filter((n) => n.kind === "control").map((n) => n.id).join(", ") || "-",
            release: chain.coverage_complete ? "ready" : "incomplete",
            locator: req.source_path
          });
        }
        return { kind: "traceability", rows };
      }
      case "evidenceBundle": {
        const bundleId =
          options?.bundleId ??
          (await this.engineService.createEvidenceBundle(settings, auth, "eng-ide", "current"))
            .bundle_id;
        const [report, verification] = await Promise.all([
          this.engineService.getEvidenceBundleReport(settings, auth, bundleId),
          this.engineService.verifyEvidenceBundle(settings, auth, bundleId)
        ]);
        return {
          kind: "evidenceBundle",
          bundle: {
            bundle_id: report.bundle_id,
            engagement_id: report.engagement_id,
            sha256: report.sha256,
            signature: report.signature,
            stage_count: report.stages.length,
            created_at: report.created_at
          },
          report,
          verification
        };
      }
      case "catalogBrowser": {
        const gate = await this.engineService.getGateStatus(settings, auth, "main");
        return {
          kind: "catalogBrowser",
          catalogVersion: this.lifecycle.currentStatus.catalogVersion ?? "0.1.0",
          controls: gate.controls.map((c) => ({
            controlId: c.control_id,
            title: c.title,
            action: c.action,
            passed: c.passed
          }))
        };
      }
    }
  }
}
