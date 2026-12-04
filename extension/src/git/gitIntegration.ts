/** Built-in VS Code Git extension API integration. @req REQ-017 */
import * as vscode from "vscode";

interface GitRemote {
  readonly name: string;
  readonly fetchUrl?: string;
  readonly pushUrl?: string;
}

interface GitRepositoryState {
  readonly HEAD?: { readonly name?: string; readonly commit?: string };
  readonly remotes: readonly GitRemote[];
}

interface GitRepository {
  readonly rootUri: vscode.Uri;
  readonly state: GitRepositoryState;
  readonly inputBox: { value: string };
  diff(cached?: boolean): Promise<string>;
}

interface GitExtensionApi {
  readonly repositories: readonly GitRepository[];
}

interface GitExtensionExports {
  getAPI(version: 1): GitExtensionApi;
}

export interface GitWorkspaceContext {
  readonly rootPath: string | undefined;
  readonly branch: string | undefined;
  readonly commitSha: string | undefined;
  readonly stagedDiff: string;
  readonly workingDiff: string;
  readonly remoteOwnerRepo: { readonly owner: string; readonly repo: string } | undefined;
  readonly prNumber: number | undefined;
}

export function parseGitHubOwnerRepo(remoteUrl: string | undefined): {
  readonly owner: string;
  readonly repo: string;
} | undefined {
  if (!remoteUrl) {
    return undefined;
  }
  const match = /github\.com[:/]([^/]+)\/([^/.]+?)(?:\.git)?$/i.exec(remoteUrl.trim());
  if (!match?.[1] || !match[2]) {
    return undefined;
  }
  return { owner: match[1], repo: match[2] };
}

export function extractPrNumberFromBranch(branch: string | undefined): number | undefined {
  if (!branch) {
    return undefined;
  }
  const match = /(?:^|\/|-)pr[-_]?([0-9]+)\b/i.exec(branch);
  if (!match?.[1]) {
    return undefined;
  }
  const parsed = Number.parseInt(match[1], 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

function getPrimaryRepository(): GitRepository | undefined {
  const gitExt = vscode.extensions.getExtension<GitExtensionExports>("vscode.git");
  const api = gitExt?.isActive ? gitExt.exports.getAPI(1) : undefined;
  return api?.repositories[0];
}

export async function readGitWorkspaceContext(): Promise<GitWorkspaceContext> {
  const repo = getPrimaryRepository();
  if (!repo) {
    return {
      rootPath: vscode.workspace.workspaceFolders?.[0]?.uri.fsPath,
      branch: undefined,
      commitSha: undefined,
      stagedDiff: "",
      workingDiff: "",
      remoteOwnerRepo: undefined,
      prNumber: undefined
    };
  }

  let stagedDiff = "";
  let workingDiff = "";
  try {
    stagedDiff = await repo.diff(true);
    workingDiff = await repo.diff(false);
  } catch {
    // Ignore diff read errors on unborn HEADs.
  }

  const branch = repo.state.HEAD?.name;
  const origin = repo.state.remotes.find((r) => r.name === "origin") ?? repo.state.remotes[0];
  return {
    rootPath: repo.rootUri.fsPath,
    branch,
    commitSha: repo.state.HEAD?.commit,
    stagedDiff,
    workingDiff,
    remoteOwnerRepo: parseGitHubOwnerRepo(origin?.fetchUrl ?? origin?.pushUrl),
    prNumber: extractPrNumberFromBranch(branch)
  };
}

export function setGitCommitMessage(message: string): boolean {
  const repo = getPrimaryRepository();
  if (!repo) {
    return false;
  }
  repo.inputBox.value = message;
  return true;
}

export function getGitCommitMessage(): string | undefined {
  return getPrimaryRepository()?.inputBox.value;
}
