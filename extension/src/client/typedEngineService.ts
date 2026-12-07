/** Typed engine service using only the generated OpenAPI client in /src/client. @req REQ-017 */
import * as vscode from "vscode";
import type { ResolvedAuthContext } from "../auth/authService.js";
import type { SdlcExtensionSettings } from "../config/settings.js";
import {
  ApiProblemError,
  createGovernanceApiClient,
  streamWorkspaceAnalysisEvents,
  type CouncilProgressEvent,
  type DiagnosticFinding,
  type GovernanceApiClientOptions
} from "./apiClient.js";
import { isProblemDetails } from "../errors/problemFormat.js";
import type { components } from "./schema.js";

function unwrap<T>(
  result: { readonly data?: T; readonly error?: unknown; readonly response: Response },
  fallbackMessage: string
): T {
  if (result.data !== undefined) {
    return result.data;
  }
  if (isProblemDetails(result.error)) {
    throw new ApiProblemError(result.error, result.response.status);
  }
  throw new Error(fallbackMessage);
}

export type FileAnalysisResponse = components["schemas"]["FileAnalysisResponse"];
export type GateStatusResponse = components["schemas"]["GateStatusResponse"];
export type RequirementListResponse = components["schemas"]["RequirementListResponse"];
export type RequirementDetail = components["schemas"]["RequirementDetail"];
export type RequirementAnalyzeResponse = components["schemas"]["RequirementAnalyzeResponse"];
export type TraceabilityChainResponse = components["schemas"]["TraceabilityChainResponse"];
export type FindingsListResponse = components["schemas"]["FindingsListResponse"];
export type NotificationsListResponse = components["schemas"]["NotificationsListResponse"];
export type GoNoGoReportResponse = components["schemas"]["GoNoGoReportResponse"];
export type ExceptionItem = components["schemas"]["ExceptionItem"];
export type ExceptionCreateRequest = components["schemas"]["ExceptionCreateRequest"];
export type EvidenceBundleCreateResponse = components["schemas"]["EvidenceBundleCreateResponse"];
export type EvidenceBundleReportResponse = components["schemas"]["EvidenceBundleReportResponse"];
export type EvidenceBundleVerifyResponse = components["schemas"]["EvidenceBundleVerifyResponse"];
export type EgressPolicyResponse = components["schemas"]["EgressPolicyResponse"];
export type CustomComplianceRuleInput = components["schemas"]["CustomComplianceRuleInput"];
export type ProjectInitRequest = components["schemas"]["ProjectInitRequest"];
export type ProjectInitResponse = components["schemas"]["ProjectInitResponse"];
export type AddCustomRuleResponse = components["schemas"]["AddCustomRuleResponse"];
export type ProjectRequirementsValidateResponse =
  components["schemas"]["ProjectRequirementsValidateResponse"];

function buildClientOptions(
  settings: SdlcExtensionSettings,
  auth: ResolvedAuthContext
): GovernanceApiClientOptions {
  const mtlsHeaders =
    settings.engineMode === "modelB" && auth.mtlsCertPath
      ? {
          issuer: "mtls:sdlc-ca",
          subject: auth.mtlsCertPath
        }
      : undefined;

  return {
    baseUrl: settings.engineUrl,
    ...(auth.token !== undefined ? { token: auth.token } : {}),
    ...(mtlsHeaders !== undefined ? { mtlsHeaders } : {})
  };
}

function toVscodeSeverity(severity: DiagnosticFinding["severity"]): vscode.DiagnosticSeverity {
  switch (severity) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "warning":
      return vscode.DiagnosticSeverity.Warning;
    case "information":
      return vscode.DiagnosticSeverity.Information;
    case "hint":
      return vscode.DiagnosticSeverity.Hint;
  }
}

export function findingsToDiagnostics(
  findings: readonly DiagnosticFinding[],
  authority: "advisory" | "authoritative"
): vscode.Diagnostic[] {
  const authorityTag = authority === "advisory" ? "ADVISORY" : "AUTHORITATIVE";
  return findings.map((f) => {
    const startLine = f.range?.start.line ?? 0;
    const startChar = f.range?.start.character ?? 0;
    const endLine = f.range?.end.line ?? startLine;
    const endChar = f.range?.end.character ?? startChar + 1;
    const range = new vscode.Range(startLine, startChar, endLine, endChar);
    const diag = new vscode.Diagnostic(
      range,
      `[${authorityTag} | ${f.gate_action}] ${f.message} (${f.evidence_ref})`,
      toVscodeSeverity(f.severity)
    );
    diag.code = f.control_id;
    diag.source = `council-sdlc (${f.tool})`;
    return diag;
  });
}

export class TypedEngineService {
  async analyzeFile(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    filePath: string,
    content: string | null,
    languageId?: string,
    diff?: string | null
  ): Promise<FileAnalysisResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/analysis/file", {
      body: {
        file_path: filePath,
        content,
        diff: diff ?? null,
        language_id: languageId ?? null,
        base_ref: "HEAD",
        head_ref: "HEAD"
      }
    });
    return unwrap(res, "File analysis failed");
  }

  async *analyzeWorkspaceStream(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    ref = "HEAD",
    includePaths: readonly string[] = []
  ): AsyncGenerator<CouncilProgressEvent, void, unknown> {
    const opts = buildClientOptions(settings, auth);
    const client = createGovernanceApiClient(opts);
    const res = await client.POST("/v1/analysis/workspace", {
      body: { ref, councils: [], include_paths: [...includePaths] }
    });
    const data = unwrap(res, "Workspace analysis failed to start");
    yield* streamWorkspaceAnalysisEvents(opts, data.job_id);
  }

  async getGateStatus(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    ref = "main"
  ): Promise<GateStatusResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/gates/{ref}", {
      params: { path: { ref } }
    });
    return unwrap(res, "Failed to fetch gate status");
  }

  async listFindings(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<FindingsListResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/findings", {
      params: { query: { limit: 50, offset: 0 } }
    });
    return unwrap(res, "Failed to list findings");
  }

  async listRequirements(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<RequirementListResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/requirements", {
      params: { query: { limit: 50, offset: 0 } }
    });
    return unwrap(res, "Failed to list requirements");
  }

  async analyzeRequirement(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    reqId: string,
    requirementText?: string
  ): Promise<RequirementAnalyzeResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/requirements/{req_id}/analyze", {
      params: { path: { req_id: reqId } },
      body: requirementText !== undefined ? { requirement_text: requirementText } : {}
    });
    return unwrap(res, "Failed to analyze requirement");
  }

  async getRequirement(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    reqId: string
  ): Promise<RequirementDetail> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/requirements/{req_id}", {
      params: { path: { req_id: reqId } }
    });
    return unwrap(res, "Failed to load requirement");
  }

  async getTraceability(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    reqId: string
  ): Promise<TraceabilityChainResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/traceability/{req_id}", {
      params: { path: { req_id: reqId } }
    });
    return unwrap(res, "Failed to fetch traceability chain");
  }

  async requestException(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    payload: ExceptionCreateRequest
  ): Promise<ExceptionItem> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/exceptions", {
      body: payload
    });
    return unwrap(res, "Failed to request policy exception");
  }

  async createEvidenceBundle(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    engagementId: string,
    release?: string
  ): Promise<EvidenceBundleCreateResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/evidence/bundle", {
      body: {
        engagement_id: engagementId,
        release: release ?? null
      }
    });
    return unwrap(res, "Failed to create evidence bundle");
  }

  async getEvidenceBundleReport(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    bundleId: string
  ): Promise<EvidenceBundleReportResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/evidence/bundle/{bundle_id}/report", {
      params: { path: { bundle_id: bundleId } }
    });
    return unwrap(res, "Failed to fetch evidence bundle audit report");
  }

  async verifyEvidenceBundle(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    bundleId: string
  ): Promise<EvidenceBundleVerifyResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/evidence/bundle/{bundle_id}/verify", {
      params: { path: { bundle_id: bundleId } }
    });
    return unwrap(res, "Failed to verify evidence bundle");
  }

  async getEgressPolicy(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<EgressPolicyResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/egress/policy");
    return unwrap(res, "Failed to fetch egress policy");
  }

  async initProjectGovernance(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    payload: ProjectInitRequest
  ): Promise<ProjectInitResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/project/init", { body: payload });
    return unwrap(res, "Failed to initialize project governance");
  }

  async addProjectCustomRule(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    payload: CustomComplianceRuleInput
  ): Promise<AddCustomRuleResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/project/rules", { body: payload });
    return unwrap(res, "Failed to add custom compliance rule");
  }

  async validateProjectRequirements(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    explainTarget?: string,
    workspaceRoot?: string
  ): Promise<ProjectRequirementsValidateResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/project/requirements/validate", {
      body: {
        workspace_root: workspaceRoot ?? null,
        explain_target: explainTarget ?? null
      }
    });
    return unwrap(res, "Failed to validate project requirements");
  }

  async prepareEgress(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    request: {
      readonly request_id?: string | null;
      readonly consumer: components["schemas"]["EgressPrepareRequest"]["consumer"];
      readonly repository_label?: components["schemas"]["EgressPrepareRequest"]["repository_label"];
      readonly paths?: readonly string[];
      readonly payload: Record<string, unknown>;
      readonly snippet?: string | null;
      readonly workspace_snippets_opt_in?: boolean;
      readonly zero_retention_terms_verified?: boolean;
    }
  ): Promise<components["schemas"]["EgressPrepareResponse"]> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/egress/prepare", {
      body: {
        consumer: request.consumer,
        payload: request.payload,
        repository_label: request.repository_label ?? "unsure",
        paths: [...(request.paths ?? [])],
        workspace_snippets_opt_in: request.workspace_snippets_opt_in ?? false,
        zero_retention_terms_verified: request.zero_retention_terms_verified ?? false,
        ...(request.request_id !== undefined ? { request_id: request.request_id } : {}),
        ...(request.snippet !== undefined ? { snippet: request.snippet } : {})
      }
    });
    return unwrap(res, "Failed to prepare egress payload");
  }

  async listNotifications(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<NotificationsListResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/notifications", {
      params: { query: { limit: 50, offset: 0 } }
    });
    return unwrap(res, "Failed to list notifications");
  }

  async getGoNoGoReport(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    release = "current"
  ): Promise<GoNoGoReportResponse> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/reports/go-no-go/{release}", {
      params: { path: { release } }
    });
    return unwrap(res, "Failed to fetch Go/No-Go report");
  }

  async listExceptions(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<components["schemas"]["ExceptionListResponse"]> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/exceptions", {
      params: { query: { limit: 50, offset: 0 } }
    });
    return unwrap(res, "Failed to list exceptions");
  }

  async getCurrentPrincipal(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext
  ): Promise<components["schemas"]["PrincipalProfileResponse"]> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.GET("/v1/principals/me");
    return unwrap(res, "Failed to fetch current principal");
  }

  async submitFindingFeedback(
    settings: SdlcExtensionSettings,
    auth: ResolvedAuthContext,
    findingId: string,
    feedback: "false_positive" | "accepted_risk",
    reason: string
  ): Promise<components["schemas"]["FindingFeedbackResponse"]> {
    const client = createGovernanceApiClient(buildClientOptions(settings, auth));
    const res = await client.POST("/v1/findings/{finding_id}/feedback", {
      params: { path: { finding_id: findingId } },
      body: { feedback, reason }
    });
    return unwrap(res, "Failed to submit finding feedback");
  }
}
