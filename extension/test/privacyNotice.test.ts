// @req REQ-023
import { describe, expect, it } from "vitest";
import { shouldShowPrivacyNotice } from "../src/gates/privacyNoticeState.js";

describe("privacy boundary first-run notice", () => {
  it("shows only for a trusted workspace that has not acknowledged it", () => {
    expect(shouldShowPrivacyNotice(true, false)).toBe(true);
    expect(shouldShowPrivacyNotice(false, false)).toBe(false);
    expect(shouldShowPrivacyNotice(true, true)).toBe(false);
  });
});
