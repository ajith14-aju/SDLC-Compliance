// @req REQ-017
import { describe, expect, it } from "vitest";
import {
  AUTHORITY_LABELS,
  ciGateDisplayText,
  localStatusText,
  type CiGateResult
} from "../src/gates/authority.js";

describe("authority labels", () => {
  it("defines exact UI strings", () => {
    expect(AUTHORITY_LABELS.advisory).toBe("ADVISORY - NOT THE GATE");
    expect(AUTHORITY_LABELS.ci).toBe("AUTHORITATIVE - CI GATE");
  });

  it("keeps local status explicitly advisory", () => {
    expect(localStatusText([{ decision: "block" }], "block")).toBe(
      "SDLC (local, advisory): BLOCK 1"
    );
  });

  it("labels only a fetched CI check as authoritative", () => {
    const fetchedCheck: CiGateResult = {
      branch: "feature/secrets",
      checkName: "sdlc-check",
      conclusion: "failure",
      pullRequestNumber: 14,
      status: "completed",
      url: "https://github.com/acme/demo/actions/runs/14"
    };

    expect(ciGateDisplayText(fetchedCheck)).toBe(
      "CI (authoritative) — AUTHORITATIVE - CI GATE: FAILURE — sdlc-check (feature/secrets)"
    );
  });
});
