// @req REQ-017
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { diagnosticSpec, parseLocalEngineReport, parseSarifFindings } from "../src/diagnostics/model.js";
import { localStatusText } from "../src/gates/authority.js";

function readFixture(name: string): unknown {
  return JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), "utf8"));
}

describe("editor diagnostics", () => {
  it("maps a local engine fixture to an advisory Error diagnostic", () => {
    const report = parseLocalEngineReport(readFixture("local-secret-report.json"));
    const [diagnostic] = report.findings.map(diagnosticSpec);

    expect(diagnostic).toEqual({
      authorityLabel: "ADVISORY - NOT THE GATE",
      code: "CTRL-SEC-001",
      line: 12,
      message: "ADVISORY - NOT THE GATE — CTRL-SEC-001 (block)",
      severity: "Error",
      source: "SDLC Council (advisory)"
    });
    expect(localStatusText(report.findings, report.decision)).toBe(
      "SDLC (local, advisory): BLOCK 1"
    );
  });

  it("maps imported SARIF decisions to VS Code severity names offline", () => {
    const findings = parseSarifFindings(readFixture("findings.sarif"), "offline-findings.sarif");
    const diagnostics = findings.map(diagnosticSpec);

    expect(diagnostics.map(({ code, line, severity, source, authorityLabel }) => ({
      code,
      line,
      severity,
      source,
      authorityLabel
    }))).toEqual([
      {
        code: "CTRL-SEC-001",
        line: 7,
        severity: "Error",
        source: "SDLC Council (advisory)",
        authorityLabel: "ADVISORY - NOT THE GATE"
      },
      {
        code: "CTRL-TEST-002",
        line: 3,
        severity: "Warning",
        source: "SDLC Council (advisory)",
        authorityLabel: "ADVISORY - NOT THE GATE"
      },
      {
        code: "CTRL-AUDIT-003",
        line: 9,
        severity: "Information",
        source: "SDLC Council (advisory)",
        authorityLabel: "ADVISORY - NOT THE GATE"
      }
    ]);
  });
});
