// @req REQ-017
import { describe, expect, it } from "vitest";
import { formatProblemMessage, isProblemDetails } from "../src/errors/problemFormat.js";

describe("problem+json error formatting", () => {
  it("detects and formats RFC 9457 ProblemDetails", () => {
    const problem = {
      type: "https://sdlc.dev/problems/rate-limit-exceeded",
      title: "Rate Limit Exceeded",
      status: 429,
      detail: "Retry after 5s.",
      code: "RATE_LIMIT_EXCEEDED",
      request_id: "req-42"
    };

    expect(isProblemDetails(problem)).toBe(true);
    expect(formatProblemMessage(problem)).toBe(
      "SDLC Governance (429 [RATE_LIMIT_EXCEEDED]): Rate Limit Exceeded — Retry after 5s. (Request-ID: req-42)"
    );
  });

  it("rejects non-problem payloads", () => {
    expect(isProblemDetails({ detail: "missing title and status" })).toBe(false);
    expect(isProblemDetails(null)).toBe(false);
  });
});
