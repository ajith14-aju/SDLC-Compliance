/** Deterministic inline diagnostics for docs/requirements/*.md. @req REQ-001 @req REQ-017 */

export interface RequirementDiagnosticItem {
  readonly code: string;
  readonly line: number;
  readonly startChar: number;
  readonly endChar: number;
  readonly severity: "warn" | "info";
  readonly message: string;
  readonly remediationHint: string;
}

const VAGUE_TERMS = [
  "fast",
  "quick",
  "easy",
  "intuitive",
  "user-friendly",
  "robust",
  "scalable",
  "secure",
  "reliable",
  "efficient"
] as const;

const VAGUE_REGEX = new RegExp(`\\b(${VAGUE_TERMS.join("|")})\\b`, "gi");
const METRIC_REGEX = /(?:<=|>=|==|<|>|at most|at least)\s*\d+/i;

export function countAcceptanceCriteria(markdown: string): number {
  const lines = markdown.split(/\r?\n/);
  let inCriteriaSection = false;
  let count = 0;

  for (const line of lines) {
    if (/^#{1,3}\s+acceptance\s+criteria/i.test(line)) {
      inCriteriaSection = true;
      continue;
    }
    if (inCriteriaSection && /^#{1,3}\s+/.test(line)) {
      inCriteriaSection = false;
      continue;
    }
    if (/^\s*[-*]\s+/.test(line) && (inCriteriaSection || METRIC_REGEX.test(line))) {
      count += 1;
    }
  }
  return count;
}

export function analyzeRequirementMarkdown(markdown: string): RequirementDiagnosticItem[] {
  const items: RequirementDiagnosticItem[] = [];
  const lines = markdown.split(/\r?\n/);

  if (countAcceptanceCriteria(markdown) === 0) {
    items.push({
      code: "CTRL-REQ-001",
      line: 0,
      startChar: 0,
      endChar: Math.max(1, (lines[0] ?? "").length),
      severity: "warn",
      message: "Requirement is missing measurable acceptance criteria.",
      remediationHint: "Add an '## Acceptance Criteria' section with measurable thresholds (e.g. <= 200 ms)."
    });
  }

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineText = lines[idx] ?? "";
    let match: RegExpExecArray | null = VAGUE_REGEX.exec(lineText);
    while (match !== null) {
      const term = match[1] ?? match[0];
      items.push({
        code: "CTRL-REQ-002",
        line: idx,
        startChar: match.index,
        endChar: match.index + term.length,
        severity: "info",
        message: `Ambiguous term '${term}' should be replaced with a measurable threshold.`,
        remediationHint: `Replace '${term}' with a concrete metric (e.g. 'p95 <= 200 ms').`
      });
      match = VAGUE_REGEX.exec(lineText);
    }
    VAGUE_REGEX.lastIndex = 0;
  }

  return items;
}
