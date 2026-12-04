/** Engine sidecar lifecycle (local process/Docker) and remote health monitoring. @req REQ-017 */
import { spawn, type ChildProcess } from "node:child_process";
import * as path from "node:path";
import * as vscode from "vscode";
import type { SdlcExtensionSettings } from "../config/settings.js";
import { createGovernanceApiClient } from "../client/apiClient.js";
import { AUTHORITY_LABELS } from "../gates/authority.js";

export type EngineHealthState = "starting" | "healthy" | "unhealthy" | "stopped" | "restricted";

export interface EngineStatusSnapshot {
  readonly mode: SdlcExtensionSettings["engineMode"];
  readonly authority: "advisory" | "authoritative";
  readonly health: EngineHealthState;
  readonly catalogVersion: string | undefined;
  readonly detail: string;
}

export class EngineLifecycleManager implements vscode.Disposable {
  private child: ChildProcess | null = null;
  private healthTimer: ReturnType<typeof setInterval> | null = null;
  private snapshot: EngineStatusSnapshot;
  private readonly onDidChangeEmitter = new vscode.EventEmitter<EngineStatusSnapshot>();
  public readonly onDidChangeStatus = this.onDidChangeEmitter.event;

  constructor(
    private readonly statusBar: vscode.StatusBarItem,
    private readonly output: vscode.OutputChannel
  ) {
    this.snapshot = {
      mode: "local",
      authority: "advisory",
      health: "stopped",
      catalogVersion: undefined,
      detail: "Engine not started"
    };
  }

  get currentStatus(): EngineStatusSnapshot {
    return this.snapshot;
  }

  setRestrictedMode(): void {
    this.updateSnapshot({
      mode: "local",
      authority: "advisory",
      health: "restricted",
      catalogVersion: undefined,
      detail: "Workspace is untrusted — engine spawn and network calls disabled"
    });
  }

  async start(
    settings: SdlcExtensionSettings,
    isTrusted: boolean,
    workspaceRoot: string | undefined
  ): Promise<void> {
    if (!isTrusted) {
      this.setRestrictedMode();
      return;
    }

    this.stop();

    const defaultAuthority = settings.engineMode === "local" ? "advisory" : "authoritative";
    this.updateSnapshot({
      mode: settings.engineMode,
      authority: defaultAuthority,
      health: "starting",
      catalogVersion: undefined,
      detail: `Connecting in ${settings.engineMode} mode...`
    });

    if (settings.engineMode === "local") {
      await this.spawnLocalSidecar(settings, workspaceRoot);
    }

    await this.checkHealth(settings);

    this.healthTimer = setInterval(() => {
      void this.checkHealth(settings);
    }, 30_000);
  }

  async restart(
    settings: SdlcExtensionSettings,
    isTrusted: boolean,
    workspaceRoot: string | undefined
  ): Promise<void> {
    this.output.appendLine("[engine] Restarting engine connection...");
    await this.start(settings, isTrusted, workspaceRoot);
  }

  async checkHealth(settings: SdlcExtensionSettings): Promise<EngineStatusSnapshot> {
    const client = createGovernanceApiClient({ baseUrl: settings.engineUrl });
    try {
      const healthRes = await client.GET("/v1/health");
      if (healthRes.data === undefined) {
        this.updateSnapshot({
          mode: settings.engineMode,
          authority: settings.engineMode === "local" ? "advisory" : "authoritative",
          health: "unhealthy",
          catalogVersion: undefined,
          detail: `Health check failed (${String(healthRes.response.status)})`
        });
        return this.snapshot;
      }

      const capsRes = await client.GET("/v1/capabilities");
      const reportedAuthority =
        settings.engineMode === "local"
          ? "advisory"
          : (capsRes.data?.authority ?? "authoritative");

      this.updateSnapshot({
        mode: settings.engineMode,
        authority: reportedAuthority,
        health: "healthy",
        catalogVersion: capsRes.data?.catalog_version,
        detail: `Engine healthy (v${healthRes.data.version})`
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : "connection failed";
      this.updateSnapshot({
        mode: settings.engineMode,
        authority: settings.engineMode === "local" ? "advisory" : "authoritative",
        health: "unhealthy",
        catalogVersion: undefined,
        detail: `Engine unreachable: ${reason}`
      });
    }
    return this.snapshot;
  }

  private async spawnLocalSidecar(
    settings: SdlcExtensionSettings,
    workspaceRoot: string | undefined
  ): Promise<void> {
    if (!workspaceRoot) {
      this.output.appendLine("[engine] No workspace folder open; skipping local sidecar spawn.");
      return;
    }

    const parsedUrl = new URL(settings.engineUrl);
    const port = parsedUrl.port || "8000";
    const host = parsedUrl.hostname || "127.0.0.1";

    if (settings.localEngineRuntime === "docker") {
      this.output.appendLine(
        `[engine] Spawning local Docker sidecar (${settings.localEngineDockerImage}) on ${host}:${port}`
      );
      this.child = spawn(
        "docker",
        [
          "run",
          "--rm",
          "-p",
          `${port}:8000`,
          "-v",
          `${workspaceRoot}:/workspace:ro`,
          settings.localEngineDockerImage
        ],
        { cwd: workspaceRoot, stdio: ["ignore", "pipe", "pipe"] }
      );
    } else {
      const engineDir = path.join(workspaceRoot, "engine");
      this.output.appendLine(
        `[engine] Spawning local FastAPI sidecar via ${settings.localEngineExecutable} on ${host}:${port}`
      );
      this.child = spawn(
        settings.localEngineExecutable,
        ["-m", "uvicorn", "app.main:app", "--app-dir", engineDir, "--host", host, "--port", port],
        { cwd: workspaceRoot, stdio: ["ignore", "pipe", "pipe"] }
      );
    }

    this.child.stdout?.on("data", (chunk: Buffer) => {
      this.output.appendLine(`[sidecar] ${chunk.toString("utf8").trimEnd()}`);
    });
    this.child.stderr?.on("data", (chunk: Buffer) => {
      this.output.appendLine(`[sidecar] ${chunk.toString("utf8").trimEnd()}`);
    });
    this.child.on("exit", (code) => {
      this.output.appendLine(`[sidecar] Process exited with code ${String(code)}`);
      this.child = null;
    });

    // Give uvicorn/docker a brief startup window before first health probe.
    await new Promise((resolve) => setTimeout(resolve, 600));
  }

  stop(): void {
    if (this.healthTimer !== null) {
      clearInterval(this.healthTimer);
      this.healthTimer = null;
    }
    if (this.child !== null) {
      this.output.appendLine("[engine] Stopping local engine sidecar...");
      this.child.kill("SIGTERM");
      this.child = null;
    }
    this.updateSnapshot({
      ...this.snapshot,
      health: "stopped",
      detail: "Engine stopped"
    });
  }

  private updateSnapshot(next: EngineStatusSnapshot): void {
    this.snapshot = next;
    const authorityText =
      next.authority === "authoritative" ? AUTHORITY_LABELS.server : AUTHORITY_LABELS.advisory;
    const healthLabel = next.health.toUpperCase();
    this.statusBar.text = `SDLC (${next.mode}, ${next.authority}): ${healthLabel}`;
    this.statusBar.tooltip = `${authorityText} — ${next.detail}`;
    this.statusBar.show();
    this.onDidChangeEmitter.fire(next);
  }

  dispose(): void {
    this.stop();
    this.onDidChangeEmitter.dispose();
  }
}
