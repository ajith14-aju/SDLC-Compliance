// @req REQ-017
import { describe, expect, it } from "vitest";
import { initializeIfTrusted } from "../src/gates/workspaceTrust.js";

describe("workspace trust gate", () => {
  it("does not initialize restricted workspaces", () => {
    let initialized = false;

    expect(initializeIfTrusted(false, () => {
      initialized = true;
    })).toBe(false);
    expect(initialized).toBe(false);
  });

  it("initializes trusted workspaces", () => {
    let initialized = false;

    expect(initializeIfTrusted(true, () => {
      initialized = true;
    })).toBe(true);
    expect(initialized).toBe(true);
  });
});
