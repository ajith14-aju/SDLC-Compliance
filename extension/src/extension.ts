/** Council SDLC VS Code extension entrypoint. @req REQ-017 */
import * as fs from "node:fs";
import * as path from "node:path";
import * as vscode from "vscode";
import { AuthService } from "./auth/authService.js";
import { GitHubCheckClient } from "./client/githubChecks.js";
import { TypedEngineService } from "./client/typedEngineService.js";
import { readSdlcSettings } from "./config/settings.js";
import { importSarif } from "./commands/importSarif.js";
import { SdlcDiagnosticsManager } from "./diagnostics/manager.js";
import { EngineLifecycleManager } from "./engine/lifecycle.js";
import { handleApiError } from "./errors/problemHandler.js";
import { ciGateDisplayText } from "./gates/authority.js";
import { showPrivacyNotice } from "./gates/privacyNotice.js";
import { initializeIfTrusted } from "./gates/workspaceTrust.js";
import { suggestReqIdFromGitContext, validateCommitMessage } from "./git/commitHelper.js";
import {
  getGitCommitMessage,
  readGitWorkspaceContext,
  setGitCommitMessage
} from "./git/gitIntegration.js";
import { HOOK_ADVISORY_NOTICE, installGitHooks, uninstallGitHooks } from "./git/hooks.js";
import { formatGovernanceStatusBar } from "./git/statusFormat.js";
import { SdlcCodeActionProvider } from "./language/codeActions.js";
import { SdlcCodeLensProvider } from "./language/codeLensProvider.js";
import { SdlcHoverProvider } from "./language/hoverProvider.js";
import { registerAiProviders } from "./providers/aiProviders.js";
import { GovernanceTelemetry } from "./telemetry/telemetry.js";
import {
  CouncilsActivityTreeProvider,
  ExceptionsTreeProvider,
  FindingsTreeProvider,
  GateStatusTreeProvider,
  TraceabilityTreeProvider
} from "./views/governanceViews.js";
import type { FindingsGroupBy } from "./views/treeModels.js";
import { SdlcWebviewManager } from "./views/webviewManager.js";
import { runUnifiedOverrideFlow } from "./workflows/overrideFlow.js";
import { BreakGlassQueue } from "./workflows/overrideValidation.js";

let initialized = false;
let lifecycleManager: EngineLifecycleManager | undefined;

export function activate(context: vscode.ExtensionContext): void {
  const output = vscode.window.createOutputChannel("Council SDLC");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  statusBar.command = "council-sdlc.gatesView.focus";
  const authService = new AuthService(context.secrets, output);
  const engineService = new TypedEngineService();
  const breakGlassQueue = new BreakGlassQueue();
  const telemetry = new GovernanceTelemetry(() => readSdlcSettings().telemetryEnabled, output);
  const lifecycle = new EngineLifecycleManager(statusBar, output);
  lifecycleManager = lifecycle;

  const gatesProvider = new GateStatusTreeProvider(lifecycle, engineService, authService);
  const findingsProvider = new FindingsTreeProvider(engineService, authService);
  const traceabilityProvider = new TraceabilityTreeProvider(engineService, authService);
  const exceptionsProvider = new ExceptionsTreeProvider(engineService, authService);
  const councilsProvider = new CouncilsActivityTreeProvider();
  const webviewManager = new SdlcWebviewManager(
    context,
    engineService,
    authService,
    lifecycle,
    output
  );
  webviewManager.registerSerializers();

  context.subscriptions.push(
    output,
    statusBar,
    lifecycle,
    vscode.window.registerTreeDataProvider("council-sdlc.gatesView", gatesProvider),
    vscode.window.registerTreeDataProvider("council-sdlc.findingsView", findingsProvider),
    vscode.window.registerTreeDataProvider("council-sdlc.traceabilityView", traceabilityProvider),
    vscode.window.registerTreeDataProvider("council-sdlc.exceptionsView", exceptionsProvider),
    vscode.window.registerTreeDataProvider("council-sdlc.councilsView", councilsProvider)
  );

  if (!vscode.workspace.isTrusted) {
    lifecycle.setRestrictedMode();
  }

  const initializeTrustedFeatures = (): void => {
    if (initialized || !vscode.workspace.isTrusted) {
      return;
    }
    initialized = true;

    void showPrivacyNotice(context);
    const rootFolder = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (rootFolder && !fs.existsSync(path.join(rootFolder, "docs", "sdlc", "ProjectDescription.md"))) {
      void vscode.window
        .showInformationMessage(
          "SDLC Governance docs not found for this workspace. Initialize ProjectDescription, ProjectObjective, and Requirements?",
          "Initialize Project",
          "Later"
        )
        .then((choice) => {
          if (choice === "Initialize Project") {
            void vscode.commands.executeCommand("council-sdlc.initProject");
          }
        });
    }
    const diagManager = new SdlcDiagnosticsManager();
    const codeLensProvider = new SdlcCodeLensProvider();
    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    void lifecycle.start(readSdlcSettings(), true, workspaceRoot);

    const runFileCheck = async (document?: vscode.TextDocument): Promise<void> => {
      const target = document ?? vscode.window.activeTextEditor?.document;
      if (!target) {
        void vscode.window.showInformationMessage("Open a file to run an SDLC check.");
        return;
      }
      const settings = readSdlcSettings();
      if (
        target.languageId === "markdown" &&
        /(?:^|[/\\])docs[/\\]requirements[/\\]REQ-[0-9]{3}\.md$/i.test(target.uri.fsPath)
      ) {
        diagManager.evaluateRequirementDocument(
          target,
          settings.engineUrl,
          settings.maxDiagnosticsPerFile
        );
        return;
      }

      const content = target.getText();
      const { seq, hash, cached } = diagManager.beginFileRequest(target.uri, content);
      if (cached !== undefined) {
        return;
      }

      const auth = await authService.resolveAuth(settings);
      try {
        const result = await engineService.analyzeFile(
          settings,
          auth,
          vscode.workspace.asRelativePath(target.uri, false),
          content,
          target.languageId
        );
        const committed = diagManager.commitFileRequest(
          target.uri,
          seq,
          hash,
          result.findings,
          settings.engineUrl,
          settings.maxDiagnosticsPerFile
        );
        if (!committed) {
          return;
        }
        statusBar.text = formatGovernanceStatusBar(
          result.findings,
          result.mode,
          result.authority
        );
        telemetry.recordEvent({
          name: "analysis.file",
          properties: {
            mode: result.mode,
            authority: result.authority,
            count: result.diagnostics_count
          }
        });
        findingsProvider.refresh();
      } catch (error) {
        handleApiError(error, output);
      }
    };

    context.subscriptions.push(
      diagManager,
      vscode.languages.registerCodeActionsProvider(
        { scheme: "file" },
        new SdlcCodeActionProvider(diagManager),
        { providedCodeActionKinds: SdlcCodeActionProvider.providedCodeActionKinds }
      ),
      vscode.languages.registerHoverProvider({ scheme: "file" }, new SdlcHoverProvider(diagManager)),
      vscode.languages.registerCodeLensProvider({ scheme: "file" }, codeLensProvider),
      vscode.commands.registerCommand("council-sdlc.checkCurrentFile", () => runFileCheck()),
      vscode.commands.registerCommand("council-sdlc.importSarif", () =>
        importSarif(diagManager.collection)
      ),
      vscode.commands.registerCommand("council-sdlc.analyzeWorkspace", async () => {
        const settings = readSdlcSettings();
        const auth = await authService.resolveAuth(settings);
        await vscode.window.withProgress(
          {
            location: vscode.ProgressLocation.Notification,
            title: "Council SDLC: Workspace Analysis",
            cancellable: false
          },
          async (progress) => {
            try {
              for await (const ev of engineService.analyzeWorkspaceStream(settings, auth)) {
                councilsProvider.recordProgress(ev);
                progress.report({
                  increment: ev.progress_pct,
                  message: `${ev.council ?? "engine"}: ${ev.message}`
                });
                if (ev.finding?.file && workspaceRoot) {
                  const findingUri = vscode.Uri.file(
                    vscode.Uri.joinPath(vscode.Uri.file(workspaceRoot), ev.finding.file).fsPath
                  );
                  diagManager.applyEngineFindings(
                    findingUri,
                    [ev.finding],
                    settings.engineUrl,
                    settings.maxDiagnosticsPerFile
                  );
                }
              }
              findingsProvider.refresh();
            } catch (error) {
              handleApiError(error, output);
            }
          }
        );
      }),
      vscode.commands.registerCommand("council-sdlc.showCiGateResult", async () => {
        const settings = readSdlcSettings();
        const auth = await authService.resolveAuth(settings);
        try {
          const gate = await engineService.getGateStatus(settings, auth, "main");
          void vscode.window.showInformationMessage(
            `SDLC Gate (${gate.mode}, ${gate.authority.toUpperCase()}) for ${gate.ref}: ${gate.decision}`
          );
        } catch (error) {
          handleApiError(error, output);
        }
      }),
      vscode.commands.registerCommand("council-sdlc.showGoNoGo", () => {
        webviewManager.open("goNoGo");
      }),
      vscode.commands.registerCommand("council-sdlc.openTraceabilityWebview", () => {
        webviewManager.open("traceability");
      }),
      vscode.commands.registerCommand(
        "council-sdlc.openEvidenceBundleWebview",
        (bundleId?: unknown) => {
          const id =
            typeof bundleId === "string" && bundleId.trim().length > 0
              ? bundleId.trim()
              : undefined;
          webviewManager.open("evidenceBundle", id ? { bundleId: id } : undefined);
        }
      ),
      vscode.commands.registerCommand("council-sdlc.openCatalogBrowserWebview", () => {
        webviewManager.open("catalogBrowser");
      }),
      vscode.commands.registerCommand("council-sdlc.filterFindings", async () => {
        const query = await vscode.window.showInputBox({
          prompt: "Filter findings by control ID, stage, file, or message (leave empty to clear)"
        });
        if (query !== undefined) {
          findingsProvider.setSearchQuery(query);
        }
      }),
      vscode.commands.registerCommand("council-sdlc.groupFindings", async () => {
        const picked = await vscode.window.showQuickPick(["stage", "control", "severity"], {
          placeHolder: "Group findings by..."
        });
        if (picked === "stage" || picked === "control" || picked === "severity") {
          findingsProvider.setGroupBy(picked satisfies FindingsGroupBy);
        }
      }),
      vscode.commands.registerCommand("council-sdlc.signIn", async () => {
        try {
          await authService.signInInteractive();
          gatesProvider.refresh();
          findingsProvider.refresh();
        } catch (error) {
          handleApiError(error, output);
        }
      }),
      vscode.commands.registerCommand("council-sdlc.restartEngine", async () => {
        await lifecycle.restart(readSdlcSettings(), vscode.workspace.isTrusted, workspaceRoot);
      }),
      vscode.commands.registerCommand("council-sdlc.selectCatalog", async () => {
        const selected = await vscode.window.showOpenDialog({
          canSelectFolders: true,
          canSelectFiles: false,
          canSelectMany: false,
          openLabel: "Select Control Catalog Folder"
        });
        if (selected?.[0]) {
          await vscode.workspace
            .getConfiguration("sdlc")
            .update("catalog.path", selected[0].fsPath, vscode.ConfigurationTarget.Workspace);
        }
      }),
      vscode.commands.registerCommand("council-sdlc.refreshViews", () => {
        gatesProvider.refresh();
        findingsProvider.refresh();
        traceabilityProvider.refresh();
        exceptionsProvider.refresh();
        councilsProvider.refresh();
      }),
      vscode.commands.registerCommand("council-sdlc.openWalkthrough", () => {
        void vscode.commands.executeCommand(
          "workbench.action.openWalkthrough",
          "sdlc-publisher-placeholder.council-sdlc#council-sdlc.gettingStarted",
          false
        );
      }),
      vscode.commands.registerCommand("council-sdlc.requestException", async (controlId?: string) => {
        const ok = await runUnifiedOverrideFlow({
          engineService,
          authService,
          output,
          breakGlassQueue,
          ...(controlId !== undefined ? { initialControlId: controlId } : {})
        });
        if (ok) {
          exceptionsProvider.refresh();
        }
      }),
      vscode.commands.registerCommand("council-sdlc.installHooks", () => {
        if (!workspaceRoot) {
          return;
        }
        const installed = installGitHooks(path.join(workspaceRoot, ".git"));
        void vscode.window.showInformationMessage(
          `Installed ${String(installed.length)} Git hook(s). ${HOOK_ADVISORY_NOTICE}`
        );
      }),
      vscode.commands.registerCommand("council-sdlc.uninstallHooks", () => {
        if (!workspaceRoot) {
          return;
        }
        const removed = uninstallGitHooks(path.join(workspaceRoot, ".git"));
        void vscode.window.showInformationMessage(
          `Removed managed SDLC blocks from ${String(removed.length)} Git hook(s).`
        );
      }),
      vscode.commands.registerCommand("council-sdlc.validateCommitMessage", async () => {
        const gitCtx = await readGitWorkspaceContext();
        const activeText = vscode.window.activeTextEditor?.document.getText();
        const suggestedReq = suggestReqIdFromGitContext(
          gitCtx.branch,
          gitCtx.stagedDiff,
          activeText
        );
        const current = getGitCommitMessage() ?? "";
        const validation = validateCommitMessage(current);
        if (validation.valid) {
          void vscode.window.showInformationMessage(
            `Commit message satisfies convention (${suggestedReq}).`
          );
          return;
        }
        const updated = current
          ? `${current.trim()}\n\n${suggestedReq}`
          : `chore: update changes\n\n${suggestedReq}`;
        setGitCommitMessage(updated);
        void vscode.window.showWarningMessage(
          `${validation.issues.join(" ")} Suggested ${suggestedReq}.`
        );
      }),
      vscode.commands.registerCommand("council-sdlc.showPullRequestPanel", async () => {
        const gitCtx = await readGitWorkspaceContext();
        const settings = readSdlcSettings();
        const auth = await authService.resolveAuth(settings);
        const branch = gitCtx.branch ?? "main";
        try {
          const gate = await engineService.getGateStatus(settings, auth, branch);
          const unmet = gate.controls.filter((c) => !c.passed).map((c) => c.control_id);
          let ghSummary = "GitHub check: offline/unconfigured";
          if (gitCtx.remoteOwnerRepo && auth.token) {
            const ghClient = new GitHubCheckClient(auth.token);
            const repoInfo = {
              owner: gitCtx.remoteOwnerRepo.owner,
              name: gitCtx.remoteOwnerRepo.repo
            };
            const prs = await ghClient.findOpenPullRequests(repoInfo, repoInfo.owner, branch);
            if (prs[0]) {
              const gh = await ghClient.getSdlcCheck(repoInfo, prs[0]);
              if (gh) {
                ghSummary = ciGateDisplayText(gh);
              }
            }
          }
          void vscode.window.showInformationMessage(
            `PR Panel (${branch}${gitCtx.prNumber ? ` #${String(gitCtx.prNumber)}` : ""}) — Gate: ${gate.decision} | Unmet: ${unmet.join(", ") || "none"} | ${ghSummary}`
          );
        } catch (error) {
          handleApiError(error, output);
        }
      }),
      lifecycle.onDidChangeStatus((snap) => {
        if (snap.health === "healthy" && breakGlassQueue.pending().length > 0) {
          const settings = readSdlcSettings();
          void authService.resolveAuth(settings).then((auth) =>
            breakGlassQueue.reconcileAll(async (entry) => {
              await engineService.requestException(settings, auth, {
                control_id: entry.controlId,
                reason: `[BREAK-GLASS ${entry.id}] ${entry.reason}`,
                expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString()
              });
            })
          );
        }
      }),
      vscode.commands.registerCommand(
        "council-sdlc.verifyEvidenceBundle",
        async (bundleId?: string) => {
          const targetId =
            bundleId ??
            (await vscode.window.showInputBox({ prompt: "Evidence Bundle ID (e.g. bnd-...)" }));
          if (!targetId) {
            return;
          }
          const settings = readSdlcSettings();
          const auth = await authService.resolveAuth(settings);
          try {
            const verify = await engineService.verifyEvidenceBundle(settings, auth, targetId);
            void vscode.window.showInformationMessage(
              `Evidence bundle ${verify.bundle_id}: ${verify.valid ? "VERIFIED" : "FAILED"}`
            );
          } catch (error) {
            handleApiError(error, output);
          }
        }
      ),
      vscode.commands.registerCommand(
        "council-sdlc.markFalsePositive",
        async (findingId?: string, controlId?: string) => {
          const targetId =
            findingId ??
            (await vscode.window.showInputBox({ prompt: "Finding ID to mark false positive" }));
          if (!targetId) {
            return;
          }
          const reason = await vscode.window.showInputBox({
            prompt: `Reason for marking ${controlId ?? targetId} as false positive`
          });
          if (!reason) {
            return;
          }
          const settings = readSdlcSettings();
          const auth = await authService.resolveAuth(settings);
          try {
            await engineService.submitFindingFeedback(
              settings,
              auth,
              targetId,
              "false_positive",
              reason
            );
            void vscode.window.showInformationMessage(`Marked ${targetId} as false positive.`);
            findingsProvider.refresh();
          } catch (error) {
            handleApiError(error, output);
          }
        }
      ),
      vscode.commands.registerCommand("council-sdlc.explainFinding", (controlId?: string) => {
        const query = controlId ? `@sdlc /explain ${controlId}` : "@sdlc /explain";
        void vscode.commands.executeCommand("workbench.action.chat.open", { query });
      }),
      vscode.workspace.onDidOpenTextDocument((document) => {
        if (document.uri.scheme === "file" && readSdlcSettings().onSaveEnforcement === "fast") {
          diagManager.scheduleDebounced(
            document.uri,
            readSdlcSettings().diagnosticsDebounceMs,
            () => runFileCheck(document)
          );
        }
      }),
      vscode.workspace.onDidSaveTextDocument((document) => {
        if (readSdlcSettings().onSaveEnforcement === "fast") {
          diagManager.scheduleDebounced(
            document.uri,
            readSdlcSettings().diagnosticsDebounceMs,
            () => runFileCheck(document)
          );
        }
      }),
      vscode.workspace.onDidCloseTextDocument((document) => {
        diagManager.clearUri(document.uri);
      })
    );

    registerAiProviders(context, engineService, authService, output);
  };

  if (!initializeIfTrusted(vscode.workspace.isTrusted, initializeTrustedFeatures)) {
    context.subscriptions.push(
      vscode.workspace.onDidGrantWorkspaceTrust(initializeTrustedFeatures)
    );
  }
}

export function deactivate(): void {
  initialized = false;
  if (lifecycleManager) {
    lifecycleManager.stop();
    lifecycleManager = undefined;
  }
}
