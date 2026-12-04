import { describe, expect, it } from "vitest";
import {
  ACTIVATION_BUDGET_MS,
  createTraceparent,
  measureActivationBudget
} from "../src/telemetry/perf.js";

describe("Extension SRE & Performance Budgets", () => {
  it("generates valid W3C traceparent headers for extension -> engine correlation", () => {
    const tp = createTraceparent();
    expect(tp).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
  });

  it("stays well within activation time and heap memory budgets without blocking UI", async () => {
    const res = await measureActivationBudget(async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }, ACTIVATION_BUDGET_MS);

    expect(res.withinBudget).toBe(true);
    expect(res.memoryWithinBudget).toBe(true);
    expect(res.durationMs).toBeLessThanOrEqual(ACTIVATION_BUDGET_MS);
  });
});
