/** Language Model Tools, MCP Server Definition Provider, and @sdlc Chat Participant. @req REQ-013 @req REQ-023 */
import * as vscode from "vscode";
import type { AuthService } from "../auth/authService.js";
import { registerSdlcChatParticipant } from "../chat/participant.js";
import type { TypedEngineService } from "../client/typedEngineService.js";
import { readSdlcSettings } from "../config/settings.js";
import type { EngineEgressGateClient } from "../gates/agentEgress.js";
import {
  createLanguageModelToolHandlers,
  type LanguageModelToolHandler
} from "../tools/engineTools.js";

function createToolEgressGate(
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
      const auth = await authService.resolveAuth(settings);
      const decision = await engineService.prepareEgress(settings, auth, {
        request_id: request.requestId,
        consumer: "third_party_agent",
        repository_label: request.repositoryLabel,
        paths: [...request.paths],
        payload:
          typeof request.payload === "object" && request.payload !== null
            ? (request.payload as Record<string, unknown>)
            : { value: request.payload },
        snippet: request.snippet ?? null,
        zero_retention_terms_verified: true,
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

function registerOneTool<TInput extends object>(
  context: vscode.ExtensionContext,
  name: string,
  handler: LanguageModelToolHandler<TInput>
): void {
  context.subscriptions.push(
    vscode.lm.registerTool<TInput>(name, {
      prepareInvocation(options) {
        const prep = handler.prepareInvocation(options.input);
        return {
          invocationMessage: prep.invocationMessage,
          ...(prep.confirmationMessages !== undefined
            ? {
                confirmationMessages: {
                  title: prep.confirmationMessages.title,
                  message: new vscode.MarkdownString(prep.confirmationMessages.message)
                }
              }
            : {})
        };
      },
      async invoke(options) {
        const text = await handler.invoke(options.input);
        return new vscode.LanguageModelToolResult([new vscode.LanguageModelTextPart(text)]);
      }
    })
  );
}

export function registerAiProviders(
  context: vscode.ExtensionContext,
  engineService: TypedEngineService,
  authService: AuthService,
  output: vscode.OutputChannel
): void {
  // 1. Language Model Tools (VS Code 1.95+)
  if (typeof vscode.lm.registerTool === "function") {
    const handlers = createLanguageModelToolHandlers({
      engine: {
        analyzeFile: (filePath, content, diff) => {
          const settings = readSdlcSettings();
          return authService
            .resolveAuth(settings)
            .then((auth) =>
              engineService.analyzeFile(settings, auth, filePath, content, undefined, diff)
            );
        },
        getGateStatus: (ref) => {
          const settings = readSdlcSettings();
          return authService
            .resolveAuth(settings)
            .then((auth) => engineService.getGateStatus(settings, auth, ref));
        },
        getTraceability: (reqId) => {
          const settings = readSdlcSettings();
          return authService
            .resolveAuth(settings)
            .then((auth) => engineService.getTraceability(settings, auth, reqId));
        },
        listRequirements: () => {
          const settings = readSdlcSettings();
          return authService
            .resolveAuth(settings)
            .then((auth) => engineService.listRequirements(settings, auth));
        },
        requestException: (payload) => {
          const settings = readSdlcSettings();
          return authService
            .resolveAuth(settings)
            .then((auth) => engineService.requestException(settings, auth, payload));
        }
      },
      egressGate: createToolEgressGate(engineService, authService),
      context: {
        get dataClassification() {
          return readSdlcSettings().dataClassification;
        },
        get thirdPartyAgentsEgress() {
          return readSdlcSettings().thirdPartyAgentsEgress;
        },
        readWorkspaceFile: async (filePath) => {
          try {
            const doc = await vscode.workspace.openTextDocument(filePath);
            return doc.getText();
          } catch {
            return null;
          }
        }
      }
    });

    registerOneTool(context, "sdlc_check_file", handlers.sdlc_check_file);
    registerOneTool(context, "sdlc_get_gate_status", handlers.sdlc_get_gate_status);
    registerOneTool(context, "sdlc_trace_requirement", handlers.sdlc_trace_requirement);
    registerOneTool(context, "sdlc_find_requirement", handlers.sdlc_find_requirement);
    registerOneTool(context, "sdlc_explain_control", handlers.sdlc_explain_control);
    registerOneTool(context, "sdlc_request_exception", handlers.sdlc_request_exception);
  }

  // 2. MCP Server Definition Provider (VS Code 1.101+)
  if (typeof vscode.lm.registerMcpServerDefinitionProvider === "function") {
    context.subscriptions.push(
      vscode.lm.registerMcpServerDefinitionProvider("council-sdlc.mcpProvider", {
        provideMcpServerDefinitions() {
          const settings = readSdlcSettings();
          const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? ".";
          const servers: vscode.McpServerDefinition[] = [
            new vscode.McpStdioServerDefinition(
              "Council SDLC Governance (stdio)",
              settings.localEngineExecutable,
              ["-m", "app.cli", "mcp", "--transport", "stdio"],
              { SDLC_WORKSPACE: workspaceRoot }
            )
          ];
          if (settings.engineMode !== "local") {
            const base = settings.engineUrl.replace(/\/+$/, "");
            servers.push(
              new vscode.McpHttpServerDefinition(
                "Council SDLC Governance (HTTP)",
                vscode.Uri.parse(`${base}/mcp`)
              )
            );
          }
          return servers;
        }
      })
    );
  }

  // 3. @sdlc Chat Participant (per ADR-001)
  registerSdlcChatParticipant(context, engineService, authService, output);
}
