/** Inline DiagnosticsCollection "SDLC Governance" with hash cache & stale-request guard. @req REQ-017 */
import * as vscode from "vscode";
import type { DiagnosticFinding } from "../client/apiClient.js";
import { InlineDiagnosticsCoordinator, sha256Content } from "./coordinator.js";
import { analyzeRequirementMarkdown } from "./requirementDiagnostics.js";

export { InlineDiagnosticsCoordinator, sha256Content };

export const SDLC_DIAGNOSTIC_COLLECTION_NAME = "SDLC Governance";
export const SDLC_DIAGNOSTIC_SOURCE = "SDLC Council";

export interface DiagnosticMetadata {
  readonly findingId: string;
  readonly controlId: string;
  readonly frameworkClause: string;
  readonly severity: DiagnosticFinding["severity"];
  readonly gateAction: DiagnosticFinding["gate_action"];
  readonly message: string;
  readonly evidenceRef: string;
  readonly remediationHint: string | undefined;
  readonly suggestedReplacement?: string | undefined;
}

export function controlExplanationUri(controlId: string, engineUrl: string): vscode.Uri {
  const base = engineUrl.replace(/\/+$/, "");
  return vscode.Uri.parse(`${base}/docs#/controls/${encodeURIComponent(controlId)}`);
}

export function mapGateActionToSeverity(
  gateAction: DiagnosticFinding["gate_action"],
  fallback: DiagnosticFinding["severity"]
): vscode.DiagnosticSeverity {
  if (gateAction === "Block") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (gateAction === "Warn") {
    return vscode.DiagnosticSeverity.Warning;
  }
  if (fallback === "error") {
    return vscode.DiagnosticSeverity.Error;
  }
  if (fallback === "warning") {
    return vscode.DiagnosticSeverity.Warning;
  }
  return vscode.DiagnosticSeverity.Information;
}

export class SdlcDiagnosticsManager implements vscode.Disposable {
  public readonly collection: vscode.DiagnosticCollection;
  private readonly coordinator = new InlineDiagnosticsCoordinator<readonly vscode.Diagnostic[]>();
  private readonly metadataByUri = new Map<string, readonly DiagnosticMetadata[]>();
  private readonly debounceTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor() {
    this.collection = vscode.languages.createDiagnosticCollection(SDLC_DIAGNOSTIC_COLLECTION_NAME);
  }

  getMetadataForUri(uri: vscode.Uri): readonly DiagnosticMetadata[] {
    return this.metadataByUri.get(uri.toString()) ?? [];
  }

  applyEngineFindings(
    uri: vscode.Uri,
    findings: readonly DiagnosticFinding[],
    engineUrl: string,
    maxPerFile: number,
    contentHash?: string
  ): number {
    const capped = findings.slice(0, Math.max(1, maxPerFile));
    const metaList: DiagnosticMetadata[] = [];
    const diagnostics = capped.map((f) => {
      const startLine = f.range?.start.line ?? 0;
      const startChar = f.range?.start.character ?? 0;
      const endLine = f.range?.end.line ?? startLine;
      const endChar = f.range?.end.character ?? startChar + 1;
      const range = new vscode.Range(startLine, startChar, endLine, endChar);

      const diag = new vscode.Diagnostic(
        range,
        f.message,
        mapGateActionToSeverity(f.gate_action, f.severity)
      );
      diag.code = {
        value: f.control_id,
        target: controlExplanationUri(f.control_id, engineUrl)
      };
      diag.source = SDLC_DIAGNOSTIC_SOURCE;
      diag.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(uri, range),
          `Evidence: ${f.evidence_ref}`
        )
      ];

      metaList.push({
        findingId: f.id,
        controlId: f.control_id,
        frameworkClause: f.requirement_id ?? "SDLC-POLICY",
        severity: f.severity,
        gateAction: f.gate_action,
        message: f.message,
        evidenceRef: f.evidence_ref,
        remediationHint: f.remediation_hint ?? undefined,
        suggestedReplacement:
          f.rule_id === "missing-req-marker" ? "# @req REQ-001\n" : undefined
      });
      return diag;
    });

    if (contentHash) {
      const { seq } = this.coordinator.beginRequest(uri.toString(), contentHash);
      this.coordinator.commitIfCurrent(uri.toString(), seq, contentHash, diagnostics);
    }

    this.metadataByUri.set(uri.toString(), metaList);
    this.collection.set(uri, diagnostics);
    return diagnostics.length;
  }

  evaluateRequirementDocument(
    document: vscode.TextDocument,
    engineUrl: string,
    maxPerFile: number
  ): number {
    const items = analyzeRequirementMarkdown(document.getText()).slice(0, Math.max(1, maxPerFile));
    const metaList: DiagnosticMetadata[] = [];
    const diagnostics = items.map((item) => {
      const range = new vscode.Range(item.line, item.startChar, item.line, item.endChar);
      const diag = new vscode.Diagnostic(
        range,
        item.message,
        item.severity === "warn"
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information
      );
      diag.code = {
        value: item.code,
        target: controlExplanationUri(item.code, engineUrl)
      };
      diag.source = SDLC_DIAGNOSTIC_SOURCE;
      diag.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(document.uri, range),
          item.remediationHint
        )
      ];
      metaList.push({
        findingId: `req-${String(item.line)}-${item.code}`,
        controlId: item.code,
        frameworkClause: "REQ-QUALITY",
        severity: item.severity === "warn" ? "warning" : "information",
        gateAction: item.severity === "warn" ? "Warn" : "Info",
        message: item.message,
        evidenceRef: document.uri.fsPath,
        remediationHint: item.remediationHint
      });
      return diag;
    });

    this.metadataByUri.set(document.uri.toString(), metaList);
    this.collection.set(document.uri, diagnostics);
    return diagnostics.length;
  }

  scheduleDebounced(
    uri: vscode.Uri,
    delayMs: number,
    runner: () => Promise<void>
  ): void {
    const key = uri.toString();
    const existing = this.debounceTimers.get(key);
    if (existing !== undefined) {
      clearTimeout(existing);
    }
    const timer = setTimeout(() => {
      this.debounceTimers.delete(key);
      void runner();
    }, delayMs);
    this.debounceTimers.set(key, timer);
  }

  beginFileRequest(uri: vscode.Uri, content: string): {
    readonly seq: number;
    readonly hash: string;
    readonly cached: readonly vscode.Diagnostic[] | undefined;
  } {
    const hash = sha256Content(content);
    const { seq, cached } = this.coordinator.beginRequest(uri.toString(), hash);
    if (cached !== undefined) {
      this.collection.set(uri, cached);
    }
    return { seq, hash, cached };
  }

  commitFileRequest(
    uri: vscode.Uri,
    seq: number,
    hash: string,
    findings: readonly DiagnosticFinding[],
    engineUrl: string,
    maxPerFile: number
  ): boolean {
    const key = uri.toString();
    const capped = findings.slice(0, Math.max(1, maxPerFile));
    const diagnostics = capped.map((f) => {
      const startLine = f.range?.start.line ?? 0;
      const startChar = f.range?.start.character ?? 0;
      const endLine = f.range?.end.line ?? startLine;
      const endChar = f.range?.end.character ?? startChar + 1;
      const range = new vscode.Range(startLine, startChar, endLine, endChar);
      const diag = new vscode.Diagnostic(
        range,
        f.message,
        mapGateActionToSeverity(f.gate_action, f.severity)
      );
      diag.code = {
        value: f.control_id,
        target: controlExplanationUri(f.control_id, engineUrl)
      };
      diag.source = SDLC_DIAGNOSTIC_SOURCE;
      diag.relatedInformation = [
        new vscode.DiagnosticRelatedInformation(
          new vscode.Location(uri, range),
          `Evidence: ${f.evidence_ref}`
        )
      ];
      return diag;
    });

    if (!this.coordinator.commitIfCurrent(key, seq, hash, diagnostics)) {
      return false;
    }

    this.applyEngineFindings(uri, findings, engineUrl, maxPerFile, hash);
    return true;
  }

  clearUri(uri: vscode.Uri): void {
    const key = uri.toString();
    this.coordinator.invalidate(key);
    this.metadataByUri.delete(key);
    this.collection.delete(uri);
  }

  dispose(): void {
    for (const timer of this.debounceTimers.values()) {
      clearTimeout(timer);
    }
    this.debounceTimers.clear();
    this.collection.dispose();
  }
}
