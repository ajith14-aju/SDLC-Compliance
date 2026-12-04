/** 5 TreeViews for the SDLC Governance activity-bar container. @req REQ-017 */
import * as path from "node:path";
import * as vscode from "vscode";
import type { AuthService } from "../auth/authService.js";
import type { CouncilProgressEvent } from "../client/apiClient.js";
import type { TypedEngineService } from "../client/typedEngineService.js";
import { readSdlcSettings } from "../config/settings.js";
import type { EngineLifecycleManager } from "../engine/lifecycle.js";
import { UI_STRINGS } from "../l10n/strings.js";
import {
  bucketExceptions,
  buildGateStageModels,
  groupAndFilterFindings,
  type CouncilRunActivity,
  type FindingsGroupBy,
  type GateIconState
} from "./treeModels.js";

export class GovernanceTreeItem extends vscode.TreeItem {
  public readonly childrenNodes: readonly GovernanceTreeItem[];

  constructor(
    label: string,
    description?: string,
    collapsibleState: vscode.TreeItemCollapsibleState = vscode.TreeItemCollapsibleState.None,
    childrenNodes: readonly GovernanceTreeItem[] = []
  ) {
    super(label, collapsibleState);
    if (description !== undefined) {
      this.description = description;
    }
    this.childrenNodes = childrenNodes;
  }
}

function iconForGateState(state: GateIconState): vscode.ThemeIcon {
  switch (state) {
    case "pass":
      return new vscode.ThemeIcon("pass", new vscode.ThemeColor("testing.iconPassed"));
    case "warn":
      return new vscode.ThemeIcon("warning", new vscode.ThemeColor("problemsWarningIcon.foreground"));
    case "block":
      return new vscode.ThemeIcon("error", new vscode.ThemeColor("problemsErrorIcon.foreground"));
  }
}

function openFileCommand(filePath: string, line = 1): vscode.Command {
  const root = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath ?? ".";
  const abs = path.isAbsolute(filePath) ? filePath : path.join(root, filePath);
  const uri = vscode.Uri.file(abs);
  const pos = new vscode.Position(Math.max(0, line - 1), 0);
  return {
    command: "vscode.open",
    title: "Open Evidence",
    arguments: [uri, { selection: new vscode.Range(pos, pos) }]
  };
}

export class GateStatusTreeProvider implements vscode.TreeDataProvider<GovernanceTreeItem> {
  private readonly emitter = new vscode.EventEmitter<GovernanceTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;

  constructor(
    private readonly lifecycle: EngineLifecycleManager,
    private readonly engineService: TypedEngineService,
    private readonly authService: AuthService
  ) {
    lifecycle.onDidChangeStatus(() => {
      this.refresh();
    });
  }

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: GovernanceTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: GovernanceTreeItem): Promise<GovernanceTreeItem[]> {
    if (element) {
      return [...element.childrenNodes];
    }
    if (!vscode.workspace.isTrusted) {
      return [new GovernanceTreeItem(UI_STRINGS.restrictedMode)];
    }
    const status = this.lifecycle.currentStatus;
    const header = new GovernanceTreeItem(
      `Authority: ${status.authority.toUpperCase()}`,
      `${status.mode} (${status.health})`
    );
    const settings = readSdlcSettings();
    const auth = await this.authService.resolveAuth(settings);
    try {
      const gate = await this.engineService.getGateStatus(settings, auth, "main");
      const stageModels = buildGateStageModels(gate.findings, gate.controls);
      const stageItems = stageModels.map((stage) => {
        const children = stage.unmetControls.map((c) => {
          const child = new GovernanceTreeItem(c.controlId, c.title);
          if (c.evidenceLocator && !c.evidenceLocator.startsWith("sha256:")) {
            child.command = openFileCommand(c.evidenceLocator, 1);
          }
          return child;
        });
        const node = new GovernanceTreeItem(
          stage.label,
          stage.state.toUpperCase(),
          children.length > 0
            ? vscode.TreeItemCollapsibleState.Expanded
            : vscode.TreeItemCollapsibleState.None,
          children
        );
        node.iconPath = iconForGateState(stage.state);
        return node;
      });
      return [header, ...stageItems];
    } catch {
      return [header, new GovernanceTreeItem("Gate data unavailable", "Connect engine")];
    }
  }
}

export class FindingsTreeProvider implements vscode.TreeDataProvider<GovernanceTreeItem> {
  private readonly emitter = new vscode.EventEmitter<GovernanceTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;
  private groupBy: FindingsGroupBy = "stage";
  private searchQuery = "";

  constructor(
    private readonly engineService: TypedEngineService,
    private readonly authService: AuthService
  ) {}

  setGroupBy(groupBy: FindingsGroupBy): void {
    this.groupBy = groupBy;
    this.refresh();
  }

  setSearchQuery(query: string): void {
    this.searchQuery = query;
    this.refresh();
  }

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: GovernanceTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: GovernanceTreeItem): Promise<GovernanceTreeItem[]> {
    if (element) {
      return [...element.childrenNodes];
    }
    if (!vscode.workspace.isTrusted) {
      return [new GovernanceTreeItem(UI_STRINGS.restrictedMode)];
    }
    const settings = readSdlcSettings();
    const auth = await this.authService.resolveAuth(settings);
    try {
      const res = await this.engineService.listFindings(settings, auth);
      const groups = groupAndFilterFindings(res.items, this.groupBy, this.searchQuery);
      if (groups.length === 0) {
        return [new GovernanceTreeItem("No matching findings", `${res.mode} (${res.authority})`)];
      }
      return groups.map((g) => {
        const children = g.items.map((f) => {
          const item = new GovernanceTreeItem(`[${f.gate_action}] ${f.control_id}`, f.message);
          if (f.file) {
            item.command = openFileCommand(f.file, (f.range?.start.line ?? 0) + 1);
          }
          return item;
        });
        return new GovernanceTreeItem(
          `${g.groupKey} (${String(g.items.length)})`,
          `grouped by ${this.groupBy}`,
          vscode.TreeItemCollapsibleState.Expanded,
          children
        );
      });
    } catch {
      return [new GovernanceTreeItem("Findings unavailable", "Connect engine")];
    }
  }
}

export class TraceabilityTreeProvider implements vscode.TreeDataProvider<GovernanceTreeItem> {
  private readonly emitter = new vscode.EventEmitter<GovernanceTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;

  constructor(
    private readonly engineService: TypedEngineService,
    private readonly authService: AuthService
  ) {}

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: GovernanceTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: GovernanceTreeItem): Promise<GovernanceTreeItem[]> {
    if (element) {
      return [...element.childrenNodes];
    }
    if (!vscode.workspace.isTrusted) {
      return [new GovernanceTreeItem(UI_STRINGS.restrictedMode)];
    }
    const settings = readSdlcSettings();
    const auth = await this.authService.resolveAuth(settings);
    try {
      const reqs = await this.engineService.listRequirements(settings, auth);
      const nodes: GovernanceTreeItem[] = [];
      for (const req of reqs.items.slice(0, 15)) {
        const chain = await this.engineService.getTraceability(settings, auth, req.id);
        const children = [...chain.backward, ...chain.forward].map((link) => {
          const item = new GovernanceTreeItem(`${link.kind.toUpperCase()}: ${link.id}`, link.title);
          if (link.locator) {
            item.command = openFileCommand(link.locator, 1);
          }
          return item;
        });
        const reqNode = new GovernanceTreeItem(
          req.id,
          chain.coverage_complete ? "complete" : "partial",
          vscode.TreeItemCollapsibleState.Collapsed,
          children
        );
        reqNode.command = openFileCommand(req.source_path, 1);
        nodes.push(reqNode);
      }
      return nodes;
    } catch {
      return [new GovernanceTreeItem("Traceability unavailable", "Connect engine")];
    }
  }
}

export class ExceptionsTreeProvider implements vscode.TreeDataProvider<GovernanceTreeItem> {
  private readonly emitter = new vscode.EventEmitter<GovernanceTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;

  constructor(
    private readonly engineService: TypedEngineService,
    private readonly authService: AuthService
  ) {}

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: GovernanceTreeItem): vscode.TreeItem {
    return element;
  }

  async getChildren(element?: GovernanceTreeItem): Promise<GovernanceTreeItem[]> {
    if (element) {
      return [...element.childrenNodes];
    }
    if (!vscode.workspace.isTrusted) {
      return [new GovernanceTreeItem(UI_STRINGS.restrictedMode)];
    }
    const settings = readSdlcSettings();
    const auth = await this.authService.resolveAuth(settings);
    try {
      const res = await this.engineService.listExceptions(settings, auth);
      const buckets = bucketExceptions(res.items);
      return buckets.map((b) => {
        const children = b.items.map(
          (e) =>
            new GovernanceTreeItem(
              `${e.control_id ?? e.finding_id ?? e.request_id} (${e.status})`,
              `Approver: ${e.approver_id ?? "pending"} — ${e.reason}`
            )
        );
        return new GovernanceTreeItem(
          `${b.bucket} (${String(b.items.length)})`,
          undefined,
          children.length > 0
            ? vscode.TreeItemCollapsibleState.Expanded
            : vscode.TreeItemCollapsibleState.None,
          children
        );
      });
    } catch {
      return [new GovernanceTreeItem("Exceptions unavailable", "Connect engine")];
    }
  }
}

export class CouncilsActivityTreeProvider implements vscode.TreeDataProvider<GovernanceTreeItem> {
  private readonly emitter = new vscode.EventEmitter<GovernanceTreeItem | undefined>();
  public readonly onDidChangeTreeData = this.emitter.event;
  private readonly activities = new Map<string, CouncilRunActivity>();

  recordProgress(ev: CouncilProgressEvent): void {
    const key = `${ev.job_id}:${ev.council ?? "engine"}`;
    const prev = this.activities.get(key);
    const round = ev.event === "job.completed" ? 3 : Math.min(3, (prev?.round ?? 0) + 1);
    this.activities.set(key, {
      jobId: ev.job_id,
      council: ev.council ?? "orchestrator",
      round,
      maxRounds: 3,
      budgetUsedUsd: Number(((prev?.budgetUsedUsd ?? 0) + 0.01).toFixed(2)),
      escalationCount: ev.finding?.gate_action === "Block" ? (prev?.escalationCount ?? 0) + 1 : (prev?.escalationCount ?? 0),
      status: ev.event === "job.completed" ? "completed" : "running",
      message: ev.message
    });
    this.refresh();
  }

  refresh(): void {
    this.emitter.fire(undefined);
  }

  getTreeItem(element: GovernanceTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(): GovernanceTreeItem[] {
    if (this.activities.size === 0) {
      return [new GovernanceTreeItem("No active council runs", "Run workspace analysis to stream")];
    }
    return [...this.activities.values()].map(
      (a) =>
        new GovernanceTreeItem(
          `${a.council} (${a.status})`,
          `Round ${String(a.round)}/${String(a.maxRounds)} | $${a.budgetUsedUsd.toFixed(2)} | Escalations: ${String(a.escalationCount)}`
        )
    );
  }
}
