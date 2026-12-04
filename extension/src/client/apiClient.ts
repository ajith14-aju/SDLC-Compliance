/** Typed OpenAPI 3.1 IDE client powered by openapi-fetch + openapi-typescript. @req REQ-017 */
import { randomUUID } from "node:crypto";
import createClient, { type Client, type Middleware } from "openapi-fetch";
import type { components, paths } from "./schema.js";

export type ProblemDetails = components["schemas"]["ProblemDetails"];
export type CouncilProgressEvent = components["schemas"]["CouncilProgressEvent"];
export type DiagnosticFinding = components["schemas"]["DiagnosticFinding"];
export type CapabilitiesResponse = components["schemas"]["CapabilitiesResponse"];

export interface GovernanceApiClientOptions {
  baseUrl: string;
  token?: string;
  mtlsHeaders?: {
    issuer: string;
    subject: string;
    fingerprint?: string;
  };
  fetch?: typeof globalThis.fetch;
}

export class ApiProblemError extends Error {
  constructor(
    public readonly problem: ProblemDetails,
    public readonly status: number
  ) {
    super(problem.detail || problem.title);
    this.name = "ApiProblemError";
  }
}

export function createGovernanceApiClient(options: GovernanceApiClientOptions): Client<paths> {
  const client = createClient<paths>({
    baseUrl: options.baseUrl,
    ...(options.fetch !== undefined ? { fetch: options.fetch } : {})
  });

  const authAndIdempotencyMiddleware: Middleware = {
    onRequest({ request }) {
      if (options.token) {
        request.headers.set("Authorization", `Bearer ${options.token}`);
      }
      if (options.mtlsHeaders) {
        request.headers.set("X-Client-Cert-Verified", "true");
        request.headers.set("X-Client-Cert-Issuer", options.mtlsHeaders.issuer);
        request.headers.set("X-Client-Cert-Subject", options.mtlsHeaders.subject);
        if (options.mtlsHeaders.fingerprint) {
          request.headers.set("X-Client-Cert-Fingerprint", options.mtlsHeaders.fingerprint);
        }
      }
      if (request.method === "POST" && !request.headers.has("Request-ID")) {
        request.headers.set("Request-ID", randomUUID());
      }
      return request;
    }
  };

  client.use(authAndIdempotencyMiddleware);
  return client;
}

export async function* streamWorkspaceAnalysisEvents(
  options: GovernanceApiClientOptions,
  jobId: string
): AsyncGenerator<CouncilProgressEvent, void, unknown> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const headers = new Headers({ Accept: "text/event-stream" });
  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }
  if (options.mtlsHeaders) {
    headers.set("X-Client-Cert-Verified", "true");
    headers.set("X-Client-Cert-Issuer", options.mtlsHeaders.issuer);
    headers.set("X-Client-Cert-Subject", options.mtlsHeaders.subject);
  }

  const base = options.baseUrl.replace(/\/+$/, "");
  const response = await fetchImpl(`${base}/v1/analysis/workspace/${encodeURIComponent(jobId)}/events`, {
    method: "GET",
    headers
  });

  if (!response.ok || response.body === null) {
    throw new Error(`Failed to open SSE stream (${String(response.status)})`);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) {
    buffer += decoder.decode(chunk.value, { stream: true });
    const frames = buffer.split("\n\n");
    buffer = frames.pop() ?? "";
    for (const frame of frames) {
      const dataLines = frame
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trim());
      if (dataLines.length === 0) {
        continue;
      }
      const parsed = JSON.parse(dataLines.join("\n")) as CouncilProgressEvent;
      yield parsed;
    }
  }
}
