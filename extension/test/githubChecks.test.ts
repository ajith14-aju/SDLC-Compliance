// @req REQ-017
import { describe, expect, it } from "vitest";
import {
  GitHubCheckClient,
  type JsonFetcher
} from "../src/client/githubChecks.js";
import { ciGateDisplayText } from "../src/gates/authority.js";

describe("GitHub Actions check lookup", () => {
  it("labels an authoritative result only after matching the branch PR and check run", async () => {
    const requests: Array<{ readonly url: URL; readonly authorization: string | null }> = [];
    const fetcher: JsonFetcher = (url, init) => {
      requests.push({
        url,
        authorization: new Headers(init.headers).get("authorization")
      });
      if (url.pathname.endsWith("/pulls")) {
        return Promise.resolve(Response.json([
          {
            state: "open",
            number: 14,
            html_url: "https://github.com/acme/demo/pull/14",
            head: {
              ref: "feature/secrets",
              sha: "abc123",
              repo: { full_name: "acme/demo" }
            }
          }
        ]));
      }
      return Promise.resolve(Response.json({
        check_runs: [
          {
            name: "sdlc-check",
            head_sha: "abc123",
            status: "completed",
            conclusion: "failure",
            html_url: "https://github.com/acme/demo/actions/runs/14/job/1",
            created_at: "2026-12-01T10:00:00Z",
            completed_at: "2026-12-01T10:02:00Z",
            app: { slug: "github-actions" }
          }
        ]
      }));
    };
    const client = new GitHubCheckClient("unit-test-session-token", fetcher);
    const repository = { owner: "acme", name: "demo" };
    const [pullRequest] = await client.findOpenPullRequests(
      repository,
      "acme",
      "feature/secrets"
    );
    expect(pullRequest).toBeDefined();
    if (pullRequest === undefined) {
      throw new Error("Expected matching pull request");
    }

    const check = await client.getSdlcCheck(repository, pullRequest);

    expect(check).toBeDefined();
    if (check === undefined) {
      throw new Error("Expected the matching SDLC check");
    }
    expect(check).toMatchObject({
      branch: "feature/secrets",
      checkName: "sdlc-check",
      conclusion: "failure",
      pullRequestNumber: 14,
      status: "completed"
    });
    expect(ciGateDisplayText(check)).toContain("CI (authoritative)");
    expect(requests.map(({ url }) => url.hostname)).toEqual([
      "api.github.com",
      "api.github.com"
    ]);
    expect(requests.every(({ authorization }) =>
      authorization === "Bearer unit-test-session-token"
    )).toBe(true);
  });
});
