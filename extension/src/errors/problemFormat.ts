/** Pure problem+json formatting helpers (no vscode dependency). @req REQ-017 */
import type { ProblemDetails } from "../client/apiClient.js";

export function isProblemDetails(value: unknown): value is ProblemDetails {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.title === "string" &&
    typeof candidate.status === "number" &&
    typeof candidate.detail === "string"
  );
}

export function formatProblemMessage(problem: ProblemDetails): string {
  const codeSuffix = problem.code ? ` [${problem.code}]` : "";
  const reqSuffix = problem.request_id ? ` (Request-ID: ${problem.request_id})` : "";
  return `SDLC Governance (${String(problem.status)}${codeSuffix}): ${problem.title} — ${problem.detail}${reqSuffix}`;
}
