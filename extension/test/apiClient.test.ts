// @req REQ-017
import { describe, expect, it } from "vitest";
import {
  createGovernanceApiClient,
  streamWorkspaceAnalysisEvents
} from "../src/client/apiClient.js";

describe("Governance OpenAPI typed client", () => {
  it("injects Bearer auth and Request-ID on POST requests", async () => {
    let capturedAuth: string | null = null;
    let capturedRequestId: string | null = null;

    const mockFetch: typeof fetch = (input) => {
      const request = input instanceof Request ? input : new Request(input);
      capturedAuth = request.headers.get("Authorization");
      capturedRequestId = request.headers.get("Request-ID");
      return Promise.resolve(
        new Response(
          JSON.stringify({
            run_id: "run-123",
            mode: "local",
            authority: "advisory",
            file_path: "src/app.py",
            findings: [],
            diagnostics_count: 0,
            evaluated_at: "2026-12-03T10:00:00Z"
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        )
      );
    };

    const client = createGovernanceApiClient({
      baseUrl: "http://127.0.0.1:8000",
      token: "test-token",
      fetch: mockFetch
    });

    const { data, error } = await client.POST("/v1/analysis/file", {
      body: {
        file_path: "src/app.py",
        content: "# @req REQ-001\nprint('ok')\n"
      }
    });

    expect(error).toBeUndefined();
    expect(data?.mode).toBe("local");
    expect(data?.authority).toBe("advisory");
    expect(capturedAuth).toBe("Bearer test-token");
    expect(capturedRequestId).toBeTruthy();
  });

  it("parses SSE council progress events", async () => {
    const ssePayload = [
      'event: job.started\ndata: {"event":"job.started","job_id":"job-1","mode":"local","authority":"advisory","progress_pct":0,"message":"start","timestamp":"2026-12-03T10:00:00Z"}\n\n',
      'event: job.completed\ndata: {"event":"job.completed","job_id":"job-1","mode":"local","authority":"advisory","progress_pct":100,"message":"done","timestamp":"2026-12-03T10:00:01Z"}\n\n'
    ].join("");

    const mockFetch: typeof fetch = () => {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(ssePayload));
          controller.close();
        }
      });
      return Promise.resolve(
        new Response(stream, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" }
        })
      );
    };

    const events = [];
    for await (const ev of streamWorkspaceAnalysisEvents(
      { baseUrl: "http://127.0.0.1:8000", token: "test-token", fetch: mockFetch },
      "job-1"
    )) {
      events.push(ev);
    }

    expect(events).toHaveLength(2);
    expect(events[0]?.event).toBe("job.started");
    expect(events[1]?.progress_pct).toBe(100);
  });
});
