/** Pure quick-fix edit specs and CodeLens extraction (no vscode dependency). @req REQ-017 */
import { countAcceptanceCriteria } from "../diagnostics/requirementDiagnostics.js";

export interface SuggestedFixSpec {
  readonly title: string;
  readonly line: number;
  readonly character: number;
  readonly insertText: string;
  readonly needsConfirmation: true;
}

export function buildSuggestedFixSpec(
  controlId: string,
  line: number,
  remediationHint?: string
): SuggestedFixSpec | undefined {
  if (controlId === "CTRL-SEC-001" && remediationHint?.includes("@req")) {
    return {
      title: "Apply suggested fix: Add @req traceability marker (preview diff)",
      line: 0,
      character: 0,
      insertText: "# @req REQ-001\n",
      needsConfirmation: true
    };
  }
  if (controlId === "CTRL-REQ-001") {
    return {
      title: "Apply suggested fix: Add Acceptance Criteria section (preview diff)",
      line: line + 1,
      character: 0,
      insertText: "\n## Acceptance Criteria\n- Operation completes in <= 200 ms at p95.\n",
      needsConfirmation: true
    };
  }
  return undefined;
}

export interface CodeLensSpec {
  readonly line: number;
  readonly title: string;
  readonly command: string;
  readonly arguments: readonly unknown[];
}

const REQ_MARKER_RE = /@req\s+(REQ-[0-9]{3})\b/g;

export function extractCodeLensesFromText(
  text: string,
  isRequirementMarkdown: boolean,
  gateLabel = "pass",
  testCountByReq: ReadonlyMap<string, number> = new Map()
): CodeLensSpec[] {
  const specs: CodeLensSpec[] = [];
  const lines = text.split(/\r?\n/);

  if (isRequirementMarkdown) {
    const criteriaCount = countAcceptanceCriteria(text);
    const reqMatch = /\b(REQ-[0-9]{3})\b/.exec(text);
    const reqId = reqMatch?.[1] ?? "REQ-001";
    const tests = testCountByReq.get(reqId) ?? 0;
    specs.push({
      line: 0,
      title: `${String(criteriaCount)} acceptance criteria | ${String(tests)} tests`,
      command: "council-sdlc.explainFinding",
      arguments: [reqId]
    });
    return specs;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i] ?? "";
    REQ_MARKER_RE.lastIndex = 0;
    const match = REQ_MARKER_RE.exec(lineText);
    if (match !== null) {
      const reqId = match[1] ?? "REQ-001";
      const tests = testCountByReq.get(reqId) ?? 1;
      specs.push({
        line: i,
        title: `${reqId} | ${String(tests)} test | gate: ${gateLabel}`,
        command: "council-sdlc.showCiGateResult",
        arguments: [reqId]
      });
    }
  }
  return specs;
}
