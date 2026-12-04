/** Status bar formatting for advisory vs authoritative governance counts. @req REQ-017 */
import type { DiagnosticFinding } from "../client/apiClient.js";

export function formatGovernanceStatusBar(
  findings: readonly DiagnosticFinding[],
  mode: "local" | "ci" | "server" | "modelB" | "model_b",
  authority: "advisory" | "authoritative"
): string {
  const open = findings.filter((f) => f.status === "open");
  const blocks = open.filter((f) => f.gate_action === "Block").length;
  const warns = open.filter((f) => f.gate_action === "Warn").length;
  const modeLabel = mode === "local" || authority === "advisory" ? `${mode}, advisory` : `${mode}, authoritative`;

  if (blocks === 0 && warns === 0) {
    return `SDLC: PASS | WARN 0 | BLOCK 0 (${modeLabel})`;
  }
  const passLabel = blocks === 0 ? "PASS" : "CHECK";
  return `SDLC: ${passLabel} | WARN ${String(warns)} | BLOCK ${String(blocks)} (${modeLabel})`;
}
