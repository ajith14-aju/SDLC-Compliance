/** Validated, sanitized contracts shared by local and imported editor diagnostics. @req REQ-017 */
import { AUTHORITY_LABELS } from "../gates/authority.js";

export type FindingDecision = "block" | "warn" | "info";
export type DiagnosticSeverityName = "Error" | "Warning" | "Information";

export interface Finding {
  readonly code: string;
  readonly decision: FindingDecision;
  readonly evidenceRef: string;
  readonly file: string;
  readonly line: number;
  readonly mode: "local" | "sarif";
}

export interface LocalEngineReport {
  readonly authority: "advisory";
  readonly authorityLabel: "ADVISORY - NOT THE GATE";
  readonly decision: "block" | "pass";
  readonly findings: readonly Finding[];
  readonly mode: "local";
  readonly runId: string;
}

export interface DiagnosticSpec {
  readonly authorityLabel: typeof AUTHORITY_LABELS.advisory;
  readonly code: string;
  readonly line: number;
  readonly message: string;
  readonly severity: DiagnosticSeverityName;
  readonly source: typeof DIAGNOSTIC_SOURCE;
}

export const DIAGNOSTIC_SOURCE = "SDLC Council (advisory)";
const ADVISORY_LABEL = AUTHORITY_LABELS.advisory;

export function diagnosticSeverityFor(decision: FindingDecision): DiagnosticSeverityName {
  switch (decision) {
    case "block":
      return "Error";
    case "warn":
      return "Warning";
    case "info":
      return "Information";
  }
}

export function diagnosticSpec(finding: Finding): DiagnosticSpec {
  return {
    authorityLabel: ADVISORY_LABEL,
    code: finding.code,
    line: finding.line,
    message: `${ADVISORY_LABEL} — ${finding.code} (${finding.decision})`,
    severity: diagnosticSeverityFor(finding.decision),
    source: DIAGNOSTIC_SOURCE
  };
}

export function parseLocalEngineReport(value: unknown): LocalEngineReport {
  if (!isRecord(value)) {
    throw new Error("Invalid engine report: expected an object");
  }
  if (
    value.mode !== "local" ||
    value.authority !== "advisory" ||
    value.authority_label !== ADVISORY_LABEL
  ) {
    throw new Error("Local engine result must carry the advisory authority label");
  }
  if (value.decision !== "block" && value.decision !== "pass") {
    throw new Error("Invalid engine report: decision must be block or pass");
  }
  if (!Array.isArray(value.findings)) {
    throw new Error("Invalid engine report: findings must be an array");
  }
  return {
    authority: "advisory",
    authorityLabel: ADVISORY_LABEL,
    decision: value.decision,
    findings: value.findings.map(parseEngineFinding),
    mode: "local",
    runId: nonEmptyString(value.run_id, "run_id")
  };
}

export function parseSarifFindings(value: unknown, evidenceFile: string): Finding[] {
  if (!isRecord(value) || value.version !== "2.1.0" || !Array.isArray(value.runs)) {
    throw new Error("Invalid SARIF: expected a 2.1.0 report with runs");
  }
  if (evidenceFile.length === 0) {
    throw new Error("Invalid SARIF evidence reference");
  }

  const findings: Finding[] = [];
  value.runs.forEach((run, runIndex) => {
    if (!isRecord(run) || !Array.isArray(run.results)) {
      throw new Error("Invalid SARIF: each run must contain a results array");
    }
    run.results.forEach((result, resultIndex) => {
      if (!isRecord(result)) {
        throw new Error("Invalid SARIF: each result must be an object");
      }
      const location = firstSarifLocation(result);
      if (location === undefined) {
        return;
      }
      findings.push({
        code: sarifCode(result),
        decision: sarifDecision(result),
        evidenceRef: `${evidenceFile}#runs[${String(runIndex)}].results[${String(resultIndex)}]`,
        file: location.file,
        line: location.line,
        mode: "sarif"
      });
    });
  });
  return findings;
}

function parseEngineFinding(value: unknown): Finding {
  if (!isRecord(value)) {
    throw new Error("Invalid engine report: finding must be an object");
  }
  if (value.mode !== "local" || value.authority !== "advisory") {
    throw new Error("Local engine finding must be advisory");
  }
  return {
    code: controlId(value.control_id, "control_id"),
    decision: parseDecision(value.decision, "finding decision"),
    evidenceRef: nonEmptyString(value.evidence_ref, "evidence_ref"),
    file: nonEmptyString(value.file, "file"),
    line: positiveLine(value.line, "line"),
    mode: "local"
  };
}

function firstSarifLocation(
  result: Record<string, unknown>
): { readonly file: string; readonly line: number } | undefined {
  const locations = result.locations;
  if (!Array.isArray(locations) || locations.length === 0 || !isRecord(locations[0])) {
    return undefined;
  }
  const physicalLocation = locations[0].physicalLocation;
  if (!isRecord(physicalLocation)) {
    return undefined;
  }
  const artifact = physicalLocation.artifactLocation;
  const region = physicalLocation.region;
  if (
    !isRecord(artifact) ||
    typeof artifact.uri !== "string" ||
    artifact.uri.length === 0 ||
    !isRecord(region) ||
    typeof region.startLine !== "number" ||
    !Number.isInteger(region.startLine) ||
    region.startLine < 1
  ) {
    return undefined;
  }
  return { file: artifact.uri, line: region.startLine };
}

function sarifCode(result: Record<string, unknown>): string {
  const properties = isRecord(result.properties) ? result.properties : undefined;
  const controlId = properties?.control_id ?? properties?.controlId;
  if (isSafeCode(controlId)) {
    return controlId;
  }
  if (isSafeCode(result.ruleId)) {
    return result.ruleId;
  }
  return "SARIF-FINDING";
}

function sarifDecision(result: Record<string, unknown>): FindingDecision {
  const properties = isRecord(result.properties) ? result.properties : undefined;
  const explicitDecision = properties?.decision;
  if (explicitDecision === "block" || explicitDecision === "warn" || explicitDecision === "info") {
    return explicitDecision;
  }
  switch (result.level) {
    case "error":
      return "block";
    case "warning":
      return "warn";
    case "note":
    case "none":
    case undefined:
      return "info";
    default:
      throw new Error("Invalid SARIF: unsupported result level");
  }
}

function parseDecision(value: unknown, field: string): FindingDecision {
  if (value !== "block" && value !== "warn" && value !== "info") {
    throw new Error(`Invalid engine report: ${field} must be block, warn, or info`);
  }
  return value;
}

function positiveLine(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(`Invalid engine report: ${field} must be a positive line number`);
  }
  return value;
}

function nonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Invalid engine report: ${field} must be a non-empty string`);
  }
  return value;
}

function controlId(value: unknown, field: string): string {
  const parsed = nonEmptyString(value, field);
  if (!isSafeCode(parsed)) {
    throw new Error(`Invalid engine report: ${field} contains unsupported characters`);
  }
  return parsed;
}

function isSafeCode(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}