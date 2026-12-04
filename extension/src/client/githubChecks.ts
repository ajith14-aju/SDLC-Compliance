/** Read-only GitHub Actions check lookup, called only by the explicit CI command. @req REQ-017 */

const API_ORIGIN = "https://api.github.com";
const REQUEST_TIMEOUT_MS = 15_000;
const CHECK_CONCLUSIONS = new Set([
  "success",
  "failure",
  "neutral",
  "cancelled",
  "timed_out",
  "action_required",
  "stale",
  "skipped"
]);

export interface GitHubRepository {
  readonly owner: string;
  readonly name: string;
}

export interface PullRequest {
  readonly branch: string;
  readonly headSha: string;
  readonly htmlUrl: string;
  readonly number: number;
}

export interface GitHubCheck {
  readonly branch: string;
  readonly checkName: string;
  readonly conclusion: string | null;
  readonly pullRequestNumber: number;
  readonly status: "queued" | "in_progress" | "completed";
  readonly url: string;
}

export type JsonFetcher = (url: URL, init: RequestInit) => Promise<Response>;

export function parseOpenPullRequests(
  value: unknown,
  expectedBranch: string,
  expectedHeadOwner: string
): PullRequest[] {
  if (!Array.isArray(value)) {
    throw new Error("GitHub returned an invalid pull-request response");
  }
  const pullRequests: PullRequest[] = [];
  for (const candidate of value) {
    if (!isRecord(candidate) || candidate.state !== "open" || !isRecord(candidate.head)) {
      continue;
    }
    const headRepository = candidate.head.repo;
    if (!isRecord(headRepository) || typeof headRepository.full_name !== "string") {
      continue;
    }
    const parts = headRepository.full_name.split("/");
    const owner = parts[0];
    if (
      candidate.head.ref !== expectedBranch ||
      parts.length !== 2 ||
      owner?.toLowerCase() !== expectedHeadOwner.toLowerCase() ||
      typeof candidate.number !== "number" ||
      !Number.isInteger(candidate.number) ||
      typeof candidate.head.sha !== "string" ||
      candidate.head.sha.length === 0 ||
      !isGitHubUrl(candidate.html_url)
    ) {
      continue;
    }
    pullRequests.push({
      branch: expectedBranch,
      headSha: candidate.head.sha,
      htmlUrl: candidate.html_url,
      number: candidate.number
    });
  }
  return pullRequests;
}

export class GitHubCheckClient {
  constructor(
    private readonly accessToken: string,
    private readonly fetcher: JsonFetcher = fetch
  ) {
    if (accessToken.length === 0) {
      throw new Error("GitHub authentication returned an empty access token");
    }
  }

  async findOpenPullRequests(
    repository: GitHubRepository,
    headOwner: string,
    branch: string
  ): Promise<PullRequest[]> {
    const query = new URLSearchParams({
      state: "open",
      head: `${headOwner}:${branch}`,
      per_page: "100"
    });
    const response = await this.getJson(
      `/repos/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.name)}/pulls?${query.toString()}`
    );
    return parseOpenPullRequests(response, branch, headOwner);
  }

  async getSdlcCheck(
    repository: GitHubRepository,
    pullRequest: PullRequest
  ): Promise<GitHubCheck | undefined> {
    const response = await this.getJson(
      `/repos/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.name)}/commits/${encodeURIComponent(pullRequest.headSha)}/check-runs?per_page=100`
    );
    if (!isRecord(response) || !Array.isArray(response.check_runs)) {
      throw new Error("GitHub returned an invalid check-run response");
    }

    const matching = response.check_runs
      .filter(isRecord)
      .filter((run) => isSdlcCheckRun(run, pullRequest.headSha))
      .map((run) => parseCheckRun(run, pullRequest))
      .filter((run): run is GitHubCheck & { readonly timestamp: number } => run !== undefined)
      .sort((left, right) => right.timestamp - left.timestamp);
    const selected = matching[0];
    if (selected === undefined) {
      return undefined;
    }
    return {
      branch: selected.branch,
      checkName: selected.checkName,
      conclusion: selected.conclusion,
      pullRequestNumber: selected.pullRequestNumber,
      status: selected.status,
      url: selected.url
    };
  }

  private async getJson(path: string): Promise<unknown> {
    const controller = new AbortController();
    const timeout = setTimeout(() => {
      controller.abort();
    }, REQUEST_TIMEOUT_MS);
    try {
      const response = await this.fetcher(new URL(path, API_ORIGIN), {
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${this.accessToken}`,
          "X-GitHub-Api-Version": "2022-11-28"
        },
        method: "GET",
        redirect: "error",
        signal: controller.signal
      });
      if (!response.ok) {
        throw new Error(`GitHub request failed with HTTP ${String(response.status)}`);
      }
      try {
        return await response.json();
      } catch {
        throw new Error("GitHub returned invalid JSON");
      }
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error("GitHub check lookup timed out");
      }
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  }
}

function isSdlcCheckRun(run: Record<string, unknown>, expectedHeadSha: string): boolean {
  return (
    (run.name === "sdlc-check" || run.name === "SDLC Governance / sdlc-check") &&
    run.head_sha === expectedHeadSha &&
    isRecord(run.app) &&
    run.app.slug === "github-actions"
  );
}

function parseCheckRun(
  value: Record<string, unknown>,
  pullRequest: PullRequest
): (GitHubCheck & { readonly timestamp: number }) | undefined {
  if (
    (value.status !== "queued" && value.status !== "in_progress" && value.status !== "completed") ||
    !(value.conclusion === null || typeof value.conclusion === "string") ||
    (value.status === "completed" &&
      (typeof value.conclusion !== "string" || !CHECK_CONCLUSIONS.has(value.conclusion))) ||
    (value.status !== "completed" && value.conclusion !== null) ||
    !isGitHubUrl(value.html_url) ||
    typeof value.name !== "string" ||
    value.name.length === 0 ||
    typeof value.created_at !== "string"
  ) {
    return undefined;
  }
  const completedAt =
    typeof value.completed_at === "string" ? Date.parse(value.completed_at) : Number.NaN;
  const startedAt =
    typeof value.started_at === "string" ? Date.parse(value.started_at) : Number.NaN;
  const createdAt = Date.parse(value.created_at);
  const timestamp = Number.isFinite(completedAt)
    ? completedAt
    : Number.isFinite(startedAt)
      ? startedAt
      : createdAt;
  if (!Number.isFinite(timestamp)) {
    return undefined;
  }
  return {
    branch: pullRequest.branch,
    checkName: value.name,
    conclusion: value.conclusion,
    pullRequestNumber: pullRequest.number,
    status: value.status,
    timestamp,
    url: value.html_url
  };
}

function isGitHubUrl(value: unknown): value is string {
  if (typeof value !== "string") {
    return false;
  }
  try {
    return new URL(value).origin === "https://github.com";
  } catch {
    return false;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}