/** Commit message convention validator and REQ-ID suggester. @req REQ-005 @req REQ-017 */

const CONVENTIONAL_HEADER =
  /^(feat|fix|docs|test|refactor|perf|ci|build|chore)(\([a-z0-9._-]+\))?:\s+\S.+/;
const REQ_REF = /\bREQ-[0-9]{3}\b/;

export interface CommitValidationResult {
  readonly valid: boolean;
  readonly issues: readonly string[];
}

export function validateCommitMessage(message: string): CommitValidationResult {
  const trimmed = message.trim();
  const lines = trimmed.split(/\r?\n/);
  const header = lines[0] ?? "";
  const issues: string[] = [];

  if (!CONVENTIONAL_HEADER.test(header)) {
    issues.push(
      "Commit subject must follow Conventional Commits (e.g. 'feat(api): add gate endpoint')."
    );
  }
  if (!REQ_REF.test(trimmed)) {
    issues.push("Commit message should reference a requirement ID (e.g. 'REQ-014').");
  }
  return {
    valid: issues.length === 0,
    issues
  };
}

export function suggestReqIdFromGitContext(
  branchName: string | undefined,
  stagedDiff: string | undefined,
  activeFileText: string | undefined
): string {
  for (const source of [branchName, stagedDiff, activeFileText]) {
    if (!source) {
      continue;
    }
    const match = /\b(REQ-[0-9]{3})\b/i.exec(source);
    if (match?.[1]) {
      return match[1].toUpperCase();
    }
  }
  return "REQ-001";
}
