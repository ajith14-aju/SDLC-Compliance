/** Extension performance budgets, non-blocking checks, and W3C traceparent. @req REQ-022 */
import * as crypto from "node:crypto";

export const ACTIVATION_BUDGET_MS = 250;
export const MAX_HEAP_DELTA_BYTES = 50 * 1024 * 1024;

export interface ActivationPerfResult {
  readonly durationMs: number;
  readonly withinBudget: boolean;
  readonly heapDeltaBytes: number;
  readonly memoryWithinBudget: boolean;
}

export function createTraceparent(): string {
  const traceId = crypto.randomBytes(16).toString("hex");
  const spanId = crypto.randomBytes(8).toString("hex");
  return `00-${traceId}-${spanId}-01`;
}

export async function measureActivationBudget(
  work: () => void | Promise<void>,
  budgetMs: number = ACTIVATION_BUDGET_MS
): Promise<ActivationPerfResult> {
  const heapBefore = process.memoryUsage().heapUsed;
  const start = performance.now();
  await Promise.resolve(work());
  const durationMs = Math.max(0, performance.now() - start);
  const heapAfter = process.memoryUsage().heapUsed;
  const heapDeltaBytes = Math.max(0, heapAfter - heapBefore);
  return {
    durationMs,
    withinBudget: durationMs <= budgetMs,
    heapDeltaBytes,
    memoryWithinBudget: heapDeltaBytes <= MAX_HEAP_DELTA_BYTES
  };
}
