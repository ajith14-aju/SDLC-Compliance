/** Pure testable @sdlc Chat Participant orchestrator. @req REQ-013 @req REQ-017 @req REQ-023 */
import type { CouncilProgressEvent, DiagnosticFinding } from "../client/apiClient.js";
import type { components } from "../client/schema.js";
import type {
  DataClassificationSetting,
  FailBehaviorSetting,
  ThirdPartyAgentEgressSetting
} from "../config/settings.js";
import { formatProblemMessage, isProblemDetails } from "../errors/problemFormat.js";
import {
  approvedAgentPayload,
  type AgentEgressRequest,
  type EngineEgressGateClient
} from "../gates/agentEgress.js";

type EvidenceBundleCreateResponse = components["schemas"]["EvidenceBundleCreateResponse"];
type EvidenceBundleVerifyResponse = components["schemas"]["EvidenceBundleVerifyResponse"];
type ExceptionCreateRequest = components["schemas"]["ExceptionCreateRequest"];
type ExceptionItem = components["schemas"]["ExceptionItem"];
type FileAnalysisResponse = components["schemas"]["FileAnalysisResponse"];
type FindingsListResponse = components["schemas"]["FindingsListResponse"];
type GateStatusResponse = components["schemas"]["GateStatusResponse"];
type GoNoGoReportResponse = components["schemas"]["GoNoGoReportResponse"];
type RequirementAnalyzeResponse = components["schemas"]["RequirementAnalyzeResponse"];
type TraceabilityChainResponse = components["schemas"]["TraceabilityChainResponse"];
type CustomComplianceRuleInput = components["schemas"]["CustomComplianceRuleInput"];
type ProjectInitRequest = components["schemas"]["ProjectInitRequest"];
type ProjectInitResponse = components["schemas"]["ProjectInitResponse"];
type AddCustomRuleResponse = components["schemas"]["AddCustomRuleResponse"];
type ProjectRequirementsValidateResponse =
  components["schemas"]["ProjectRequirementsValidateResponse"];

export function prepareChatContextForModel(
  gate: EngineEgressGateClient,
  request: Omit<AgentEgressRequest, "consumer"> & { readonly consumer?: "vscode_lm" }
): Promise<unknown> {
  return approvedAgentPayload(gate, { ...request, consumer: "vscode_lm" });
}

export type SdlcSlashCommand =
  | "init"
  | "addNewRule"
  | "requirements"
  | "design"
  | "review"
  | "security"
  | "trace"
  | "gate"
  | "exception"
  | "release"
  | "audit"
  | "analyze-codebase"
  | "explain";

export interface ChatEvidenceAnchor {
  readonly filePath: string;
  readonly line: number;
  readonly label?: string;
}

export interface ChatActionButton {
  readonly command: string;
  readonly title: string;
  readonly arguments?: readonly unknown[];
}

export interface ChatFollowupItem {
  readonly prompt: string;
  readonly label: string;
  readonly command?: SdlcSlashCommand;
}

export interface ChatStreamSink {
  progress(message: string): void;
  markdown(value: string): void;
  anchor(target: ChatEvidenceAnchor): void;
  button(action: ChatActionButton): void;
}

export interface ChatLanguageModelClient {
  summarize(minimalPrompt: string, cancellationRequested: () => boolean): Promise<string>;
}

export interface ChatEngineClient {
  analyzeFile(
    filePath: string,
    content: string | null,
    diff?: string | null
  ): Promise<FileAnalysisResponse>;
  analyzeRequirement(reqId: string, text?: string): Promise<RequirementAnalyzeResponse>;
  getGateStatus(ref: string): Promise<GateStatusResponse>;
  listFindings(stage?: string): Promise<FindingsListResponse>;
  getTraceability(reqId: string): Promise<TraceabilityChainResponse>;
  requestException(payload: ExceptionCreateRequest): Promise<ExceptionItem>;
  getGoNoGoReport(release: string): Promise<GoNoGoReportResponse>;
  createEvidenceBundle(engagementId: string, release?: string): Promise<EvidenceBundleCreateResponse>;
  verifyEvidenceBundle(bundleId: string): Promise<EvidenceBundleVerifyResponse>;
  analyzeWorkspaceStream?(
    ref?: string,
    includePaths?: readonly string[]
  ): AsyncGenerator<CouncilProgressEvent, void, unknown>;
  initProjectGovernance?(payload: ProjectInitRequest): Promise<ProjectInitResponse>;
  addProjectCustomRule?(payload: CustomComplianceRuleInput): Promise<AddCustomRuleResponse>;
  validateProjectRequirements?(
    explainTarget?: string,
    workspaceRoot?: string
  ): Promise<ProjectRequirementsValidateResponse>;
}

export interface ChatTurnContext {
  readonly command: string | undefined;
  readonly prompt: string;
  readonly historyPrompts: readonly string[];
  readonly workspaceRoot?: string;
  readonly activeFilePath: string | undefined;
  readonly activeFileContent: string | undefined;
  readonly selectionText: string | undefined;
  readonly gitDiff: string | undefined;
  readonly referencedFiles: readonly { readonly path: string; readonly content?: string }[];
  readonly dataClassification: DataClassificationSetting;
  readonly thirdPartyAgentsEgress: ThirdPartyAgentEgressSetting;
  readonly failBehavior: FailBehaviorSetting;
  readonly isCancellationRequested: () => boolean;
}

export interface ChatTurnResult {
  readonly command: SdlcSlashCommand;
  readonly followups: readonly ChatFollowupItem[];
  readonly usedLanguageModel: boolean;
}

export interface MinimalSummaryPayload {
  readonly kind: string;
  readonly mode: string;
  readonly authority: string;
  readonly decision?: string;
  readonly findings: readonly {
    readonly control_id: string;
    readonly gate_action: string;
    readonly severity: string;
    readonly message: string;
    readonly evidence_ref: string;
    readonly file: string | null;
  }[];
  readonly snippet?: string;
}

export function formatModeAuthorityHeader(
  mode: string,
  authority: "advisory" | "authoritative"
): string {
  const displayMode = mode === "local" || mode === "model_b" ? mode : "server";
  return `**Mode:** \`${displayMode} (${authority})\``;
}

export function extractReqId(text: string): string | undefined {
  const match = /#?(REQ-[0-9]{3})\b/i.exec(text);
  return match?.[1]?.toUpperCase();
}

export function extractControlId(text: string): string | undefined {
  const match = /\b(CTRL-[A-Z0-9]+-[0-9]{3})\b/i.exec(text);
  return match?.[1]?.toUpperCase();
}

export function resolveReqIdFromContext(ctx: ChatTurnContext): string {
  const fromPrompt = extractReqId(ctx.prompt);
  if (fromPrompt) {
    return fromPrompt;
  }
  if (ctx.selectionText) {
    const fromSel = extractReqId(ctx.selectionText);
    if (fromSel) {
      return fromSel;
    }
  }
  if (ctx.activeFileContent) {
    const fromDoc = extractReqId(ctx.activeFileContent);
    if (fromDoc) {
      return fromDoc;
    }
  }
  if (ctx.activeFilePath) {
    const fromPath = extractReqId(ctx.activeFilePath);
    if (fromPath) {
      return fromPath;
    }
  }
  for (let i = ctx.historyPrompts.length - 1; i >= 0; i -= 1) {
    const hist = ctx.historyPrompts[i];
    if (hist !== undefined) {
      const fromHist = extractReqId(hist);
      if (fromHist) {
        return fromHist;
      }
    }
  }
  return "REQ-001";
}

export function routeNaturalPrompt(
  explicitCommand: string | undefined,
  prompt: string
): SdlcSlashCommand {
  const normalized = explicitCommand?.trim().toLowerCase();
  const valid: readonly SdlcSlashCommand[] = [
    "init",
    "addNewRule",
    "requirements",
    "design",
    "review",
    "security",
    "trace",
    "gate",
    "exception",
    "release",
    "audit",
    "analyze-codebase",
    "explain"
  ];
  if (normalized) {
    const matched = valid.find((cmd) => cmd.toLowerCase() === normalized);
    if (matched) {
      return matched;
    }
  }

  const lower = prompt.toLowerCase();
  if (/\b(init|initialize project|scaffold governance|new project)\b/.test(lower)) {
    return "init";
  }
  if (/\b(addnewrule|add new rule|add custom rule|new compliance rule)\b/.test(lower)) {
    return "addNewRule";
  }
  if (/\b(pr ready|ready to merge|merge|gate|block|blocking)\b/.test(lower)) {
    return "gate";
  }
  if (/\b(go\/no-go|go no go|release|ship)\b/.test(lower)) {
    return "release";
  }
  if (/\b(trace|traceability|chain)\b/.test(lower)) {
    return "trace";
  }
  if (/\b(exception|override|waiver|waive)\b/.test(lower)) {
    return "exception";
  }
  if (/\b(audit|bundle|evidence)\b/.test(lower)) {
    return "audit";
  }
  if (/\b(explain|what is|why)\b/.test(lower)) {
    return "explain";
  }
  if (/\b(design|stride|threat|adr)\b/.test(lower)) {
    return "design";
  }
  if (/\b(requirement|req-|nfr|ambiguity|acceptance)\b/.test(lower)) {
    return "requirements";
  }
  if (/\b(analyze codebase|entire codebase|full codebase|whole repo|scan codebase)\b/.test(lower)) {
    return "analyze-codebase";
  }
  if (/\b(review|diff|code)\b/.test(lower)) {
    return "review";
  }
  return "security";
}

function buildMinimalSummaryPayload(
  kind: string,
  mode: string,
  authority: "advisory" | "authoritative",
  findings: readonly DiagnosticFinding[],
  decision?: string
): MinimalSummaryPayload {
  return {
    kind,
    mode,
    authority,
    ...(decision !== undefined ? { decision } : {}),
    findings: findings.slice(0, 10).map((f) => ({
      control_id: f.control_id,
      gate_action: f.gate_action,
      severity: f.severity,
      message: f.message,
      evidence_ref: f.evidence_ref,
      file: f.file ?? null
    }))
  };
}

async function maybeSummarizeWithLm(
  deps: {
    readonly egressGate: EngineEgressGateClient;
    readonly languageModel?: ChatLanguageModelClient;
  },
  ctx: ChatTurnContext,
  payload: MinimalSummaryPayload
): Promise<{ readonly summary: string | undefined; readonly usedLm: boolean }> {
  if (
    !deps.languageModel ||
    ctx.thirdPartyAgentsEgress === "off" ||
    ctx.dataClassification === "sensitive" ||
    ctx.dataClassification === "unsure" ||
    ctx.isCancellationRequested()
  ) {
    return { summary: undefined, usedLm: false };
  }

  try {
    const approved = await approvedAgentPayload(deps.egressGate, {
      requestId: `chat-${String(Date.now())}`,
      consumer: "vscode_lm",
      repositoryLabel: ctx.dataClassification,
      paths: payload.findings.map((f) => f.file).filter((f): f is string => f !== null),
      payload,
      workspaceSnippetsOptIn: false
    });
    if (ctx.isCancellationRequested()) {
      return { summary: undefined, usedLm: false };
    }
    const prompt =
      "Rephrase these engine-produced governance findings concisely in plain language. " +
      "Do NOT invent or change any pass/fail decision.\n" +
      JSON.stringify(approved);
    const summary = await deps.languageModel.summarize(prompt, ctx.isCancellationRequested);
    return { summary: summary.trim() || undefined, usedLm: true };
  } catch {
    return { summary: undefined, usedLm: false };
  }
}

function emitFindingList(
  stream: ChatStreamSink,
  findings: readonly DiagnosticFinding[]
): void {
  if (findings.length === 0) {
    stream.markdown("\nNo findings reported.\n");
    return;
  }
  stream.markdown("\n| Control | Action | Severity | Message |\n| --- | --- | --- | --- |\n");
  for (const f of findings) {
    stream.markdown(
      `| \`${f.control_id}\` | **${f.gate_action}** | ${f.severity} | ${f.message} |\n`
    );
  }
  const anchored = findings.filter((f) => Boolean(f.file));
  if (anchored.length > 0) {
    stream.markdown("\n**Locations:** ");
    for (const f of anchored) {

      if(!f.file) {
        continue;
      }
      const line = (f.range?.start.line ?? 0) + 1;
      stream.anchor({ filePath: f.file, line, label: `${f.control_id} (${f.evidence_ref})` });
      stream.markdown(" ");
    }
    stream.markdown("\n");
  }
}
export async function handleSdlcChatTurn(
  deps: {
    readonly engine: ChatEngineClient;
    readonly egressGate: EngineEgressGateClient;
    readonly languageModel?: ChatLanguageModelClient;
  },
  ctx: ChatTurnContext,
  stream: ChatStreamSink
): Promise<ChatTurnResult> {
  const command = routeNaturalPrompt(ctx.command, ctx.prompt);

  if (ctx.isCancellationRequested()) {
    stream.markdown("Request cancelled before contacting the engine.");
    return { command, followups: [], usedLanguageModel: false };
  }

  try {
    switch (command) {
      case "init": {
        if (!deps.engine.initProjectGovernance) {
          stream.markdown("Project initialization is not available in this engine client.");
          return { command, usedLanguageModel: false, followups: [] };
        }
        stream.progress("Scaffolding ProjectDescription, ProjectObjective, and Requirements...");
        const desc = ctx.prompt.trim() || undefined;
        const initRes = await deps.engine.initProjectGovernance({
          workspace_root: ctx.workspaceRoot ?? null,
          project_name: "SDLC Project",
          description: desc ?? null,
          custom_rule: null
        });
        const filesList =
          initRes.created_files.length > 0
            ? initRes.created_files.map((f) => `- \`${f}\``).join("\n")
            : "- All governance files already exist.";
        stream.markdown(
          `### Project Governance Initialized\n` +
            `${initRes.message}\n\n` +
            `**Files:**\n${filesList}\n` +
            `- **Active Custom Rules:** ${String(initRes.custom_rules_count)}\n`
        );
        stream.button({
          command: "council-sdlc.addNewRule",
          title: "Add Custom Compliance Rule"
        });
        return {
          command,
          usedLanguageModel: false,
          followups: [
            { label: "Validate Requirements & Assign IDs", prompt: "", command: "requirements" },
            { label: "Add Custom Rule", prompt: "No print statements | print\\( | Avoid debug print() in production", command: "addNewRule" }
          ]
        };
      }

      case "addNewRule": {
        if (!deps.engine.addProjectCustomRule) {
          stream.markdown("Custom rule management is not available in this engine client.");
          return { command, usedLanguageModel: false, followups: [] };
        }
        const raw = ctx.prompt.trim();
        if (!raw) {
          stream.markdown(
            "### Add a Custom Compliance Rule\n" +
              "Provide a rule as `Title | regex_or_pattern | violation message`, for example:\n" +
              "`@sdlc /addNewRule No TODOs in prod | TODO: | Resolve TODO markers before release`\n\n" +
              "Or click below to use the interactive wizard."
          );
          stream.button({
            command: "council-sdlc.addNewRule",
            title: "Open Add Custom Rule Wizard"
          });
          return { command, usedLanguageModel: false, followups: [] };
        }
        const parts = raw.split("|").map((s) => s.trim()).filter(Boolean);
        const title = parts[0] ?? "Custom Compliance Rule";
        const pattern = parts[1] ?? parts[0] ?? raw;
        const message = parts[2] ?? `Violation of custom rule: ${title}`;
        stream.progress(`Saving custom rule "${title}" and scanning codebase...`);
        const ruleRes = await deps.engine.addProjectCustomRule({
          workspace_root: ctx.workspaceRoot ?? null,
          title,
          pattern,
          severity: "warning",
          gate_action: "Warn",
          stage: "security",
          message
        });
        stream.markdown(
          `### Custom Rule Saved & Validated: \`${ruleRes.rule_id}\`\n` +
            `- **Title:** ${ruleRes.title}\n` +
            `- **Files Scanned:** ${String(ruleRes.files_scanned)}\n` +
            `- **Violations Found:** ${String(ruleRes.findings.length)}\n`
        );
        emitFindingList(stream, ruleRes.findings);
        stream.button({
          command: "council-sdlc.refreshViews",
          title: "Refresh Findings & Gates"
        });
        return {
          command,
          usedLanguageModel: false,
          followups: [
            { label: "Check Gate Status", prompt: "", command: "gate" },
            { label: "Generate Audit Report", prompt: "", command: "audit" }
          ]
        };
      }

      case "requirements": {
        const trimmedPrompt = ctx.prompt.trim();
        const explainMatch = /^explain\s+(.+)$/i.exec(trimmedPrompt);
        const isProjectValidate =
          deps.engine.validateProjectRequirements !== undefined &&
          !ctx.selectionText &&
          (trimmedPrompt.length === 0 ||
            explainMatch !== null ||
            /\b(project|objective|obj-|description|drift|validate|all)\b/i.test(trimmedPrompt));

        if (isProjectValidate && deps.engine.validateProjectRequirements) {
          const explainTarget = explainMatch?.[1]?.trim();
          stream.progress(
            explainTarget
              ? `Explaining ${explainTarget} and checking alignment...`
              : "Validating Description -> Objectives -> Requirements, drift, and design coverage..."
          );
          const vRes = await deps.engine.validateProjectRequirements(
            explainTarget,
            ctx.workspaceRoot
          );
          const driftLines: string[] = [];
          if (vRes.added_requirements.length > 0) {
            driftLines.push(`- **Added Requirements:** ${vRes.added_requirements.join(", ")}`);
          }
          if (vRes.removed_requirements.length > 0) {
            driftLines.push(`- **Removed Requirements:** ${vRes.removed_requirements.join(", ")}`);
          }
          if (vRes.unaddressed_in_design.length > 0) {
            driftLines.push(
              `- **Unaddressed in Design Docs:** ${vRes.unaddressed_in_design.join(", ")}`
            );
          }
          if (vRes.stale_in_design.length > 0) {
            driftLines.push(`- **Stale in Design Docs:** ${vRes.stale_in_design.join(", ")}`);
          }
          stream.markdown(
            `${formatModeAuthorityHeader(vRes.mode, vRes.authority)}\n\n` +
              `### Project Requirements Governance\n` +
              `- **Objectives Tracked:** ${String(vRes.objectives_count)} | **Requirements Tracked:** ${String(vRes.requirements_count)}\n` +
              (driftLines.length > 0 ? `${driftLines.join("\n")}\n` : "") +
              (vRes.explanation ? `\n#### Explanation\n${vRes.explanation}\n` : "")
          );
          emitFindingList(stream, vRes.findings);
          stream.button({
            command: "council-sdlc.refreshViews",
            title: "Refresh Requirements & Gates"
          });
          return {
            command,
            usedLanguageModel: false,
            followups: [
              { label: "Explain OBJ-001", prompt: "explain OBJ-001", command: "requirements" },
              { label: "Run Full Codebase Scan", prompt: "", command: "analyze-codebase" },
              { label: "Check Gate", prompt: "", command: "gate" }
            ]
          };
        }

        const reqId = resolveReqIdFromContext(ctx);
        stream.progress(`Requirements council: 3 agents debating ${reqId}, round 2/3`);
        const reqText = ctx.selectionText ?? (trimmedPrompt || undefined);
        const res = await deps.engine.analyzeRequirement(reqId, reqText);
        stream.markdown(
          `${formatModeAuthorityHeader(res.mode, res.authority)}\n\n` +
            `### Requirement Analysis: \`${res.requirement_id}\`\n` +
            `- **Quality Score:** ${String(res.quality_score)}/100\n`
        );
        emitFindingList(stream, res.findings);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("requirements", res.mode, res.authority, res.findings)
        );
        if (lm.summary) {
          stream.markdown(`\n**Summary:** ${lm.summary}\n`);
        }
        stream.button({
          command: "council-sdlc.refreshViews",
          title: "Refresh Requirements View"
        });
        return {
          command,
          usedLanguageModel: lm.usedLm,
          followups: [
            { label: `Trace ${reqId}`, prompt: reqId, command: "trace" },
            { label: "Check Gate", prompt: "", command: "gate" }
          ]
        };
      }

      case "design": {
        stream.progress("Design council: STRIDE & checklist review, round 1/2");
        const targetPath =
          ctx.referencedFiles[0]?.path ?? ctx.activeFilePath ?? "docs/adr/ADR-001-extension-stack.md";
        const content =
          ctx.referencedFiles[0]?.content ?? ctx.selectionText ?? ctx.activeFileContent ?? "";
        const res = await deps.engine.analyzeFile(targetPath, content);
        stream.markdown(
          `${formatModeAuthorityHeader(res.mode, res.authority)}\n\n` +
            `### Design & STRIDE Review: \`${res.file_path}\`\n` +
            `- **Diagnostics:** ${String(res.diagnostics_count)}\n`
        );
        emitFindingList(stream, res.findings);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("design", res.mode, res.authority, res.findings)
        );
        if (lm.summary) {
          stream.markdown(`\n**Summary:** ${lm.summary}\n`);
        }
        return {
          command,
          usedLanguageModel: lm.usedLm,
          followups: [{ label: "Check Gate", prompt: "", command: "gate" }]
        };
      }

      case "review": {
        stream.progress("Code Review council: evaluating diff and selection");
        const targetPath = ctx.referencedFiles[0]?.path ?? ctx.activeFilePath ?? "workspace.diff";
        const diffOrContent =
          ctx.gitDiff ?? ctx.selectionText ?? ctx.referencedFiles[0]?.content ?? ctx.activeFileContent ?? "";
        const res = await deps.engine.analyzeFile(
          targetPath,
          ctx.gitDiff ? null : diffOrContent,
          ctx.gitDiff ?? null
        );
        stream.markdown(
          `${formatModeAuthorityHeader(res.mode, res.authority)}\n\n` +
            `### Code Review: \`${res.file_path}\`\n` +
            `- **Findings:** ${String(res.diagnostics_count)}\n`
        );
        emitFindingList(stream, res.findings);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("review", res.mode, res.authority, res.findings)
        );
        if (lm.summary) {
          stream.markdown(`\n**Summary:** ${lm.summary}\n`);
        }
        stream.button({ command: "council-sdlc.checkCurrentFile", title: "Re-run File Check" });
        return {
          command,
          usedLanguageModel: lm.usedLm,
          followups: [
            { label: "Security Findings", prompt: "", command: "security" },
            { label: "Gate Status", prompt: "", command: "gate" }
          ]
        };
      }

      case "security": {
        stream.progress("Security council: consolidating workspace findings");
        const res = await deps.engine.listFindings("security");
        stream.markdown(
          `${formatModeAuthorityHeader(res.mode, res.authority)}\n\n` +
            `### Workspace Security Findings (${String(res.page.total)} total)\n`
        );
        emitFindingList(stream, res.items);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("security", res.mode, res.authority, res.items)
        );
        if (lm.summary) {
          stream.markdown(`\n**Summary:** ${lm.summary}\n`);
        }
        stream.button({ command: "council-sdlc.analyzeWorkspace", title: "Run Full Workspace Scan" });
        return {
          command,
          usedLanguageModel: lm.usedLm,
          followups: [
            { label: "Gate Status", prompt: "", command: "gate" },
            { label: "Request Exception", prompt: "", command: "exception" }
          ]
        };
      }

      case "trace": {
        const reqId = resolveReqIdFromContext(ctx);
        stream.progress(`Tracing requirement ${reqId} across design, code, tests, and controls`);
        const trace = await deps.engine.getTraceability(reqId);
        stream.markdown(
          `### Traceability Chain: \`${trace.req_id}\` — ${trace.title}\n` +
            `- **Coverage Complete:** ${trace.coverage_complete ? "YES" : "NO"}\n` +
            `- **Backward (${String(trace.backward.length)}):** ${
              trace.backward.map((n) => `\`${n.id}\` (${n.kind})`).join(", ") || "none"
            }\n` +
            `- **Forward (${String(trace.forward.length)}):** ${
              trace.forward.map((n) => `\`${n.id}\` (${n.kind})`).join(", ") || "none"
            }\n`
        );
        for (const node of [...trace.backward, ...trace.forward]) {
          if (node.locator) {
            stream.anchor({ filePath: node.locator, line: 1, label: node.id });
          }
        }
        return {
          command,
          usedLanguageModel: false,
          followups: [{ label: "Analyze Requirement", prompt: reqId, command: "requirements" }]
        };
      }

      case "gate": {
        stream.progress("Evaluating branch/PR gate decision");
        const ref = ctx.prompt.trim().split(/\s+/)[0] || "main";
        const gate = await deps.engine.getGateStatus(ref);
        stream.markdown(
          `${formatModeAuthorityHeader(gate.mode, gate.authority)}\n\n` +
            `### Gate Decision for \`${gate.ref}\`: **${gate.decision}**\n`
        );
        emitFindingList(stream, gate.findings);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("gate", gate.mode, gate.authority, gate.findings, gate.decision)
        );
        if (lm.summary) {
          stream.markdown(`\n**Summary:** ${lm.summary}\n`);
        }
        stream.button({ command: "council-sdlc.showGoNoGo", title: "Open Go/No-Go Report" });
        return {
          command,
          usedLanguageModel: lm.usedLm,
          followups: [
            { label: "Release Readiness", prompt: "current", command: "release" },
            { label: "Request Exception", prompt: "", command: "exception" }
          ]
        };
      }

      case "exception": {
        stream.progress("Preparing policy exception request");
        const controlId = extractControlId(ctx.prompt) ?? "CTRL-SEC-001";
        const reason = ctx.prompt.trim() || "Requested via @sdlc chat";
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
        const exc = await deps.engine.requestException({
          control_id: controlId,
          reason,
          expires_at: expiresAt
        });
        stream.markdown(
          `### Policy Exception Requested: \`${exc.request_id}\`\n` +
            `- **Control:** \`${exc.control_id ?? "N/A"}\`\n` +
            `- **Status:** \`${exc.status}\` (requires independent human approver != \`${exc.requested_by}\`)\n` +
            `- **Expires:** \`${exc.expires_at}\`\n` +
            `- **Evidence:** \`${exc.evidence_ref}\`\n`
        );
        stream.button({ command: "council-sdlc.requestException", title: "Manage Exceptions" });
        return { command, usedLanguageModel: false, followups: [] };
      }

      case "release": {
        stream.progress("Release council: compiling Go / No-Go readiness");
        const release = ctx.prompt.trim().split(/\s+/)[0] || "current";
        const report = await deps.engine.getGoNoGoReport(release);
        stream.markdown(
          `${formatModeAuthorityHeader(report.mode, report.authority)}\n\n` +
            `### Go / No-Go Readiness (\`${report.release}\`): **${report.decision.toUpperCase()}**\n` +
            `${report.summary}\n`
        );
        emitFindingList(stream, report.findings);
        stream.button({ command: "council-sdlc.showGoNoGo", title: "View Full Go/No-Go Webview" });
        return {
          command,
          usedLanguageModel: false,
          followups: [{ label: "Generate Audit Bundle", prompt: "", command: "audit" }]
        };
      }

      case "audit": {
        const words = ctx.prompt.trim().split(/\s+/).filter(Boolean);
        const maybeBundleId = words.find((w) => w.startsWith("bnd-"));
        if (maybeBundleId) {
          stream.progress(`Verifying evidence bundle ${maybeBundleId}`);
          const verify = await deps.engine.verifyEvidenceBundle(maybeBundleId);
          stream.markdown(
            `### Evidence Bundle Verification: \`${verify.bundle_id}\`\n` +
              `- **Valid:** ${verify.valid ? "VERIFIED" : "FAILED"}\n` +
              `- **SHA-256:** \`${verify.sha256}\`\n` +
              `- **Stages:** ${verify.verified_stages.join(", ")}\n`
          );
          stream.button({
            command: "council-sdlc.openEvidenceBundleWebview",
            title: "Open Read-Only Audit Report",
            arguments: [verify.bundle_id]
          });
          return { command, usedLanguageModel: false, followups: [] };
        }
        stream.progress("Audit council: assembling and signing 7-stage evidence bundle");
        const bundle = await deps.engine.createEvidenceBundle("eng-ide", "current");
        stream.markdown(
          `### Signed Evidence Bundle Created: \`${bundle.bundle_id}\`\n` +
            `- **SHA-256:** \`${bundle.sha256}\`\n` +
            `- **Stages:** ${String(bundle.stage_count)}\n`
        );
        stream.button({
          command: "council-sdlc.openEvidenceBundleWebview",
          title: "Open Read-Only Audit Report",
          arguments: [bundle.bundle_id]
        });
        stream.button({
          command: "council-sdlc.verifyEvidenceBundle",
          title: "Verify Evidence Bundle",
          arguments: [bundle.bundle_id]
        });
        return {
          command,
          usedLanguageModel: false,
          followups: [
            { label: "Verify Bundle", prompt: bundle.bundle_id, command: "audit" }
          ]
        };
      }

      case "analyze-codebase": {
        if (!deps.engine.analyzeWorkspaceStream) {
          stream.markdown("Full codebase analysis streaming is unavailable on this engine client.");
          return { command, usedLanguageModel: false, followups: [] };
        }
        const ref = ctx.prompt.trim().split(/\s+/)[0] || "HEAD";
        const includePaths = ctx.workspaceRoot ? [ctx.workspaceRoot] : [];
        stream.progress(`Scanning entire codebase at ${ref} across SDLC councils...`);

        const councilUpdates: { readonly council: string; readonly message: string }[] = [];
        const streamedFindings: DiagnosticFinding[] = [];
        let mode: string = "local";
        let authority: "advisory" | "authoritative" = "advisory";
        let completedMessage = "Codebase council analysis completed.";

        for await (const ev of deps.engine.analyzeWorkspaceStream(ref, includePaths)) {
          if (ctx.isCancellationRequested()) {
            stream.markdown("Codebase analysis cancelled.");
            return { command, usedLanguageModel: false, followups: [] };
          }
          mode = ev.mode;
          authority = ev.authority;
          if (ev.event === "job.started") {
            stream.progress(ev.message);
          } else if (ev.event === "council.finding" && ev.finding) {
            streamedFindings.push(ev.finding);
          } else if (ev.event === "council.progress") {
            const label = ev.council ?? ev.stage ?? "council";
            stream.progress(`[${String(ev.progress_pct)}%] ${label}: ${ev.message}`);
            councilUpdates.push({ council: label, message: ev.message });
          } else if (ev.event === "job.completed") {
            completedMessage = ev.message;
          }
        }

        const findingsRes = await deps.engine.listFindings();
        const findings = findingsRes.items.length > 0 ? findingsRes.items : streamedFindings;
        const errors = findings.filter((f) => f.severity === "error").length;
        const warnings = findings.filter((f) => f.severity === "warning").length;
        const infos = findings.length - errors - warnings;

        stream.markdown(
          `${formatModeAuthorityHeader(mode, authority)}\n\n` +
            `### Full Codebase Analysis (\`${ref}\`)\n` +
            `${completedMessage}\n\n` +
            `- **Total Findings:** ${String(findings.length)} ` +
            `(${String(errors)} error, ${String(warnings)} warning, ${String(infos)} info)\n`
        );

        if (councilUpdates.length > 0) {
          stream.markdown("\n#### Council Reviews\n");
          for (const update of councilUpdates) {
            stream.markdown(`- **${update.council}:** ${update.message}\n`);
          }
        }

        const displayLimit = 25;
        emitFindingList(stream, findings.slice(0, displayLimit));
        if (findings.length > displayLimit) {
          stream.markdown(
            `\n*Showing top ${String(displayLimit)} of ${String(findings.length)} findings. Open the Go/No-Go report or Problems panel to inspect all.*\n`
          );
        }

        stream.button({ command: "council-sdlc.showGoNoGo", title: "Open Go/No-Go Report" });
        stream.button({ command: "council-sdlc.refreshViews", title: "Refresh Governance Views" });
        return {
          command,
          usedLanguageModel: false,
          followups: [
            { label: "Check Gate Status", prompt: "", command: "gate" },
            { label: "Release Readiness", prompt: "current", command: "release" },
            { label: "Generate Audit Bundle", prompt: "", command: "audit" }
          ]
        };
      }

      case "explain": {
        const controlId = extractControlId(ctx.prompt);
        stream.progress("Looking up control/finding explanation");
        const findings = await deps.engine.listFindings();
        const matched = controlId
          ? findings.items.filter((f) => f.control_id === controlId)
          : findings.items.slice(0, 3);
        stream.markdown(
          `${formatModeAuthorityHeader(findings.mode, findings.authority)}\n\n` +
            `### Explanation${controlId ? `: \`${controlId}\`` : ""}\n`
        );
        emitFindingList(stream, matched);
        const lm = await maybeSummarizeWithLm(
          deps,
          ctx,
          buildMinimalSummaryPayload("explain", findings.mode, findings.authority, matched)
        );
        if (lm.summary) {
          stream.markdown(`\n**Plain-Language Explanation:** ${lm.summary}\n`);
        }
        return { command, usedLanguageModel: lm.usedLm, followups: [] };
      }
    }
  } catch (error) {
    if (isProblemDetails(error)) {
      stream.markdown(`**Engine Error:** ${formatProblemMessage(error)}`);
      return { command, followups: [], usedLanguageModel: false };
    }
    const msg = error instanceof Error ? error.message : "Engine unreachable";
    const failPolicy =
      ctx.failBehavior === "block"
        ? "FAIL-CLOSED (`sdlc.failBehavior = block`)"
        : `FAIL-OPEN ADVISORY (\`sdlc.failBehavior = ${ctx.failBehavior}\`)`;
    stream.markdown(
      `**Engine Offline / Error:** ${msg}\n\n` +
        `Active policy: **${failPolicy}**.`
    );
    stream.button({ command: "council-sdlc.restartEngine", title: "Restart Engine Connection" });
    return { command, followups: [], usedLanguageModel: false };
  }
}
