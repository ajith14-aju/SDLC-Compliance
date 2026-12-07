/** VS Code @sdlc Chat Participant integration. @req REQ-013 @req REQ-017 @req REQ-023 */
import * as path from "node:path";
import * as vscode from "vscode";
import type { AuthService } from "../auth/authService.js";
import type { TypedEngineService } from "../client/typedEngineService.js";
import { readSdlcSettings } from "../config/settings.js";
import type { EngineEgressGateClient } from "../gates/agentEgress.js";
import {
  handleSdlcChatTurn,
  type ChatEngineClient,
  type ChatFollowupItem,
  type ChatLanguageModelClient,
  type ChatStreamSink,
  type ChatTurnContext
} from "./core.js";

function createDefaultEgressGate(
  engineService: TypedEngineService,
  authService: AuthService
): EngineEgressGateClient {
  return {
    async prepare(request) {
      const settings = readSdlcSettings();
      if (settings.thirdPartyAgentsEgress === "off") {
        return {
          requestId: request.requestId,
          allowed: false,
          payload: null,
          reasonCode: "EGRESS_DISABLED_BY_SETTING"
        };
      }
      if (
        request.repositoryLabel === "sensitive" ||
        request.repositoryLabel === "unsure"
      ) {
        return {
          requestId: request.requestId,
          allowed: false,
          payload: null,
          reasonCode: "SENSITIVE_OR_UNSURE_CLASSIFICATION"
        };
      }
      const auth = await authService.resolveAuth(settings);
      const decision = await engineService.prepareEgress(settings, auth, {
        request_id: request.requestId,
        consumer: request.consumer,
        repository_label: request.repositoryLabel,
        paths: [...request.paths],
        payload:
          typeof request.payload === "object" && request.payload !== null
            ? (request.payload as Record<string, unknown>)
            : { value: request.payload },
        snippet: request.snippet ?? null,
        workspace_snippets_opt_in: request.workspaceSnippetsOptIn
      });
      return {
        requestId: decision.request_id,
        allowed: decision.allowed,
        payload: decision.payload,
        reasonCode: decision.reason_code
      };
    }
  };
}

function createLmAdapter(
  model: vscode.LanguageModelChat | undefined,
  token: vscode.CancellationToken
): ChatLanguageModelClient | undefined {
  if (!model) {
    return undefined;
  }
  return {
    async summarize(minimalPrompt: string): Promise<string> {
      const response = await model.sendRequest(
        [vscode.LanguageModelChatMessage.User(minimalPrompt)],
        {},
        token
      );
      let text = "";
      for await (const part of response.text) {
        text += part;
      }
      return text;
    }
  };
}

async function collectReferencedFiles(
  references: readonly vscode.ChatPromptReference[]
): Promise<{ readonly path: string; readonly content?: string }[]> {
  const results: { readonly path: string; readonly content?: string }[] = [];
  for (const ref of references) {
    if (ref.value instanceof vscode.Uri) {
      try {
        const doc = await vscode.workspace.openTextDocument(ref.value);
        results.push({
          path: vscode.workspace.asRelativePath(ref.value, false),
          content: doc.getText()
        });
      } catch {
        results.push({ path: vscode.workspace.asRelativePath(ref.value, false) });
      }
    } else if (ref.value instanceof vscode.Location) {
      results.push({ path: vscode.workspace.asRelativePath(ref.value.uri, false) });
    }
  }
  return results;
}

export function registerSdlcChatParticipant(
  context: vscode.ExtensionContext,
  engineService: TypedEngineService,
  authService: AuthService,
  output: vscode.OutputChannel
): void {
  const lastFollowups = new Map<string, readonly ChatFollowupItem[]>();

  const participant = vscode.chat.createChatParticipant(
    "council-sdlc.governance",
    async (request, chatContext, stream, token) => {
      const settings = readSdlcSettings();
      const auth = await authService.resolveAuth(settings);
      const editor = vscode.window.activeTextEditor;
      const activeFilePath = editor
        ? vscode.workspace.asRelativePath(editor.document.uri, false)
        : undefined;
      const activeFileContent = editor ? editor.document.getText() : undefined;
      const selectionText =
        editor && !editor.selection.isEmpty
          ? editor.document.getText(editor.selection)
          : undefined;
      const referencedFiles = await collectReferencedFiles(request.references);
      const historyPrompts = chatContext.history
        .filter((turn): turn is vscode.ChatRequestTurn => turn instanceof vscode.ChatRequestTurn)
        .map((turn) => (turn.command ? `/${turn.command} ${turn.prompt}` : turn.prompt));

      const engineClient: ChatEngineClient = {
        analyzeFile: (filePath, content, diff) =>
          engineService.analyzeFile(settings, auth, filePath, content, undefined, diff),
        analyzeRequirement: (reqId, text) =>
          engineService.analyzeRequirement(settings, auth, reqId, text),
        getGateStatus: (ref) => engineService.getGateStatus(settings, auth, ref),
        listFindings: () => engineService.listFindings(settings, auth),
        getTraceability: (reqId) => engineService.getTraceability(settings, auth, reqId),
        requestException: (payload) => engineService.requestException(settings, auth, payload),
        getGoNoGoReport: (release) => engineService.getGoNoGoReport(settings, auth, release),
        createEvidenceBundle: (engagementId, release) =>
          engineService.createEvidenceBundle(settings, auth, engagementId, release),
        verifyEvidenceBundle: (bundleId) =>
          engineService.verifyEvidenceBundle(settings, auth, bundleId),
        initProjectGovernance: (payload) =>
          engineService.initProjectGovernance(settings, auth, payload),
        addProjectCustomRule: (payload) =>
          engineService.addProjectCustomRule(settings, auth, payload),
        validateProjectRequirements: (explainTarget, workspaceRoot) =>
          engineService.validateProjectRequirements(settings, auth, explainTarget, workspaceRoot),
        analyzeWorkspaceStream: (ref, includePaths) =>
          engineService.analyzeWorkspaceStream(settings, auth, ref, includePaths)
      };

      const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? ".";
      const streamSink: ChatStreamSink = {
        progress: (msg) => {
          stream.progress(msg);
        },
        markdown: (md) => {
          stream.markdown(md);
        },
        anchor: (target) => {
          const abs = path.isAbsolute(target.filePath)
            ? target.filePath
            : path.join(workspaceRoot, target.filePath);
          const uri = vscode.Uri.file(abs).with({ fragment: `L${String(target.line)}` });
          stream.anchor(uri, target.label);
        },
        button: (action) => {
          stream.button({
            command: action.command,
            title: action.title,
            ...(action.arguments ? { arguments: [...action.arguments] } : {})
          });
        }
      };

      const turnCtx: ChatTurnContext = {
        command: request.command,
        ...(workspaceRoot ? { workspaceRoot } : {}),
        prompt: request.prompt,
        historyPrompts,
        activeFilePath,
        activeFileContent,
        selectionText,
        gitDiff: undefined,
        referencedFiles,
        dataClassification: settings.dataClassification,
        thirdPartyAgentsEgress: settings.thirdPartyAgentsEgress,
        failBehavior: settings.failBehavior,
        isCancellationRequested: () => token.isCancellationRequested
      };

      const lmClient = createLmAdapter(request.model, token);
      const result = await handleSdlcChatTurn(
        {
          engine: engineClient,
          egressGate: createDefaultEgressGate(engineService, authService),
          ...(lmClient !== undefined ? { languageModel: lmClient } : {})
        },
        turnCtx,
        streamSink
      );

      lastFollowups.set(result.command, result.followups);
      output.appendLine(`[chat] @sdlc /${result.command} completed (lm=${String(result.usedLanguageModel)})`);
      return { metadata: { command: result.command } };
    }
  );

  participant.followupProvider = {
    provideFollowups(result) {
      const cmd = (result.metadata as { command?: string } | undefined)?.command ?? "";
      const items = lastFollowups.get(cmd) ?? [];
      return items.map((item) => ({
        prompt: item.prompt,
        label: item.label,
        ...(item.command ? { command: item.command } : {})
      }));
    }
  };

  context.subscriptions.push(participant);
}
