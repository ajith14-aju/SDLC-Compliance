// @req REQ-017
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { InlineDiagnosticsCoordinator, sha256Content } from "../src/diagnostics/coordinator.js";
import { diagnosticSpec, parseSarifFindings } from "../src/diagnostics/model.js";
import { analyzeRequirementMarkdown } from "../src/diagnostics/requirementDiagnostics.js";
import { buildSuggestedFixSpec, extractCodeLensesFromText } from "../src/language/specs.js";

describe("inline governance feedback", () => {
  it("maps fixture SARIF findings to expected diagnostic specs offline", () => {
    const sarif = JSON.parse(
      readFileSync(new URL("./fixtures/findings.sarif", import.meta.url), "utf8")
    ) as unknown;
    const findings = parseSarifFindings(sarif, "ci-findings.sarif");
    const specs = findings.map(diagnosticSpec);

    expect(specs).toHaveLength(3);
    expect(specs[0]?.code).toBe("CTRL-SEC-001");
    expect(specs[0]?.severity).toBe("Error");
    expect(specs[1]?.code).toBe("CTRL-TEST-002");
    expect(specs[1]?.severity).toBe("Warning");
    expect(specs[2]?.code).toBe("CTRL-AUDIT-003");
    expect(specs[2]?.severity).toBe("Information");
  });

  it("discards stale responses and serves content-hash cache hits", () => {
    const coord = new InlineDiagnosticsCoordinator<readonly string[]>();
    const uri = "file:///repo/src/app.ts";
    const hash1 = sha256Content("v1");
    const hash2 = sha256Content("v2");

    const req1 = coord.beginRequest(uri, hash1);
    const req2 = coord.beginRequest(uri, hash2);

    // Stale response for req1 must be discarded because req2 is newer
    expect(coord.commitIfCurrent(uri, req1.seq, hash1, ["stale-finding"])).toBe(false);
    // Current response for req2 is committed
    expect(coord.commitIfCurrent(uri, req2.seq, hash2, ["fresh-finding"])).toBe(true);

    // Subsequent identical content hash hits cache
    const req3 = coord.beginRequest(uri, hash2);
    expect(req3.cached).toEqual(["fresh-finding"]);
  });

  it("flags missing acceptance criteria and ambiguity words in requirement markdown", () => {
    const items = analyzeRequirementMarkdown("# REQ-001\nThe API must be fast and easy to use.\n");
    expect(items.some((i) => i.code === "CTRL-REQ-001")).toBe(true);
    expect(items.filter((i) => i.code === "CTRL-REQ-002").length).toBeGreaterThanOrEqual(2);
  });

  it("produces quick-fix WorkspaceEdit spec with diff-preview confirmation and CodeLenses", () => {
    const fix = buildSuggestedFixSpec("CTRL-REQ-001", 0);
    expect(fix).toBeDefined();
    expect(fix?.needsConfirmation).toBe(true);
    expect(fix?.insertText).toContain("## Acceptance Criteria");

    const codeLenses = extractCodeLensesFromText("// @req REQ-014\nfunction verify() {}", false, "pass");
    expect(codeLenses[0]?.title).toBe("REQ-014 | 1 test | gate: pass");

    const reqLenses = extractCodeLensesFromText(
      "# REQ-014\n## Acceptance Criteria\n- A <= 1\n- B <= 2\n- C <= 3\n",
      true
    );
    expect(reqLenses[0]?.title).toBe("3 acceptance criteria | 0 tests");
  });
});
