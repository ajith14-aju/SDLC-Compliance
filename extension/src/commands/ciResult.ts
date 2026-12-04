/** User-initiated read of the current branch's GitHub Actions gate. @req REQ-017 */
import * as vscode from "vscode";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { GitHubCheckClient, type GitHubRepository, type PullRequest } from "../client/githubChecks.js";
import { ciGateDisplayText } from "../gates/authority.js";

interface GitRemote {
  readonly name: string;
  readonly fetchUrl?: string;
  readonly pushUrl?: string;
}

interface GitRepository {
  readonly rootUri: vscode.Uri;
  readonly state: {
    readonly HEAD?: { readonly name?: string };
    readonly remotes: readonly GitRemote[];
  };
}

interface GitApi {
  readonly repositories: readonly GitRepository[];
}

interface GitExtension {
  getAPI(version: 1): GitApi;
}

interface ParsedGitHubRemote {
  readonly repository: GitHubRepository;
}

export async function showCiGateResult(): Promise<void> {
  if (!vscode.workspace.isTrusted) {
    return;
  }
  try {
    const repository = await currentGitRepository();
    if (repository === undefined) {
      await vscode.window.showInformationMessage("No Git repository is available for this workspace.");
      return;
    }

    const branch = repository.state.HEAD?.name;
    if (branch === undefined || branch.length === 0) {
      await vscode.window.showInformationMessage("The current Git repository has no checked-out branch.");
      return;
    }
    const remoteUrl = selectRemoteUrl(repository.state.remotes);
    if (remoteUrl === undefined) {
      await vscode.window.showInformationMessage("The current Git repository has no GitHub remote.");
      return;
    }
    const remote = parseGitHubRemote(remoteUrl);
    if (remote === undefined) {
      await vscode.window.showInformationMessage("CI lookup supports GitHub.com remotes only.");
      return;
    }

    const session = await vscode.authentication.getSession("github", ["repo"], {
      createIfNone: true
    });
    const client = new GitHubCheckClient(session.accessToken);
    const pullRequests = await client.findOpenPullRequests(
      remote.repository,
      remote.repository.owner,
      branch
    );
    const pullRequest = await choosePullRequest(pullRequests);
    if (pullRequest === undefined) {
      await vscode.window.showInformationMessage(`No open pull request was found for ${branch}.`);
      return;
    }

    const check = await client.getSdlcCheck(remote.repository, pullRequest);
    if (check === undefined) {
      await vscode.window.showInformationMessage(
        `No GitHub Actions sdlc-check was found for PR #${String(pullRequest.number)}.`
      );
      return;
    }
    const action = await vscode.window.showInformationMessage(ciGateDisplayText(check), "Open CI check");
    if (action === "Open CI check") {
      await vscode.env.openExternal(vscode.Uri.parse(check.url));
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : "Unexpected CI lookup error";
    await vscode.window.showErrorMessage(`CI gate lookup failed: ${message}`);
  }
}

export function parseGitHubRemote(remoteUrl: string): ParsedGitHubRemote | undefined {
  let pathname: string;
  if (/^(?:[^@/]+@)?github\.com:/i.test(remoteUrl)) {
    pathname = remoteUrl.replace(/^(?:[^@/]+@)?github\.com:/i, "");
  } else {
    try {
      const parsed = new URL(remoteUrl);
      if (
        parsed.hostname.toLowerCase() !== "github.com" ||
        (parsed.protocol !== "https:" && parsed.protocol !== "ssh:") ||
        parsed.username.length > 0 ||
        parsed.password.length > 0
      ) {
        return undefined;
      }
      pathname = parsed.pathname;
    } catch {
      return undefined;
    }
  }

  const parts = pathname.replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "").split("/");
  const owner = parts[0];
  const name = parts[1];
  if (
    parts.length !== 2 ||
    owner === undefined ||
    name === undefined ||
    !/^[A-Za-z0-9_.-]+$/.test(owner) ||
    !/^[A-Za-z0-9_.-]+$/.test(name)
  ) {
    return undefined;
  }
  return { repository: { owner, name } };
}

async function currentGitRepository(): Promise<GitRepository | undefined> {
  const extension = vscode.extensions.getExtension<GitExtension>("vscode.git");
  if (extension === undefined) {
    throw new Error("The built-in VS Code Git extension is unavailable");
  }
  const git = await extension.activate();
  const repositories = git.getAPI(1).repositories;
  const activeUri = vscode.window.activeTextEditor?.document.uri;
  if (activeUri !== undefined) {
    return repositories
      .filter((repository) => isParentPath(repository.rootUri.fsPath, activeUri.fsPath))
      .sort((left, right) => right.rootUri.fsPath.length - left.rootUri.fsPath.length)[0];
  }
  const workspaceUri = vscode.workspace.workspaceFolders?.[0]?.uri;
  return repositories.find((repository) => repository.rootUri.toString() === workspaceUri?.toString());
}

function isParentPath(parent: string, child: string): boolean {
  const path = relative(resolve(parent), resolve(child));
  return path === "" || (path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path));
}

function selectRemoteUrl(remotes: readonly GitRemote[]): string | undefined {
  const selected = remotes.find((remote) => remote.name === "origin") ?? remotes[0];
  return selected?.fetchUrl ?? selected?.pushUrl;
}

async function choosePullRequest(
  pullRequests: readonly PullRequest[]
): Promise<PullRequest | undefined> {
  if (pullRequests.length === 0) {
    return undefined;
  }
  if (pullRequests.length === 1) {
    return pullRequests[0];
  }
  const selected = await vscode.window.showQuickPick(
    pullRequests.map((pullRequest) => ({
      label: `#${String(pullRequest.number)} ${pullRequest.branch}`,
      description: pullRequest.htmlUrl,
      pullRequest
    })),
    { placeHolder: "Choose the current branch's open pull request" }
  );
  return selected?.pullRequest;
}