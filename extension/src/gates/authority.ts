/** UI authority contract and unknown-authority guard. @req REQ-017 */
export const AUTHORITY_LABELS = {
  advisory: "ADVISORY - NOT THE GATE",
  ci: "AUTHORITATIVE - CI GATE",
  server: "AUTHORITATIVE - SERVER GATE",
  unknown: "AUTHORITY UNKNOWN - NO DECISION"
} as const;

export const CI_RESULT_LABEL = "CI (authoritative)";

export function localStatusText(
  findings: readonly { readonly decision: "block" | "warn" | "info" }[],
  decision: "block" | "pass"
): string {
  const blocks = findings.filter((finding) => finding.decision === "block").length;
  const warnings = findings.filter((finding) => finding.decision === "warn").length;
  const information = findings.filter((finding) => finding.decision === "info").length;

  if (decision === "block" || blocks > 0) {
    return `SDLC (local, advisory): BLOCK ${String(blocks)}`;
  }
  if (warnings > 0) {
    return `SDLC (local, advisory): WARN ${String(warnings)}`;
  }
  if (information > 0) {
    return `SDLC (local, advisory): INFO ${String(information)}`;
  }
  return "SDLC (local, advisory): PASS 0";
}

export interface CiGateResult {
  readonly branch: string;
  readonly checkName: string;
  readonly conclusion: string | null;
  readonly pullRequestNumber: number;
  readonly status: "queued" | "in_progress" | "completed";
  readonly url: string;
}

export function ciGateDisplayText(result: CiGateResult): string {
  const outcome = result.conclusion ?? result.status;
  return `${CI_RESULT_LABEL} — ${AUTHORITY_LABELS.ci}: ${outcome.toUpperCase()} — ${result.checkName} (${result.branch})`;
}
