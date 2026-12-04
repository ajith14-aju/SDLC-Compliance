/** Local deterministic CLI adapter; it has no network or telemetry behavior. @req REQ-017 */
import { execFile } from "node:child_process";
import { parseLocalEngineReport, type LocalEngineReport } from "../diagnostics/model.js";

const CLI_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_OUTPUT_BYTES = 4 * 1024 * 1024;
const BLOCKING_EXIT_CODE = 1;

export class EngineClient {
  constructor(private readonly executable: string) {}

  async checkFile(
    filePath: string,
    workingDirectory: string,
    baseRef: string,
    headRef: string
  ): Promise<LocalEngineReport> {
    const environment: NodeJS.ProcessEnv = { ...process.env, GITHUB_ACTIONS: "false" };
    delete environment.GITHUB_TOKEN;
    delete environment.GH_TOKEN;
    delete environment.GIT_ASKPASS;
    delete environment.SSH_AUTH_SOCK;
    const stdout = await new Promise<string>((resolve, reject) => {
      execFile(
        this.executable,
        ["check", "--base", baseRef, "--head", headRef, "--file", filePath, "--json"],
        {
          cwd: workingDirectory,
          encoding: "utf8",
          maxBuffer: MAX_OUTPUT_BYTES,
          timeout: CLI_TIMEOUT_MS,
          env: environment
        },
        (error, output) => {
          if (error !== null && error.code !== BLOCKING_EXIT_CODE && error.code !== "1") {
            reject(new Error("Local SDLC engine check failed"));
            return;
          }
          resolve(output);
        }
      );
    });

    let report: unknown;
    try {
      report = JSON.parse(stdout);
    } catch {
      throw new Error("Local SDLC engine returned invalid JSON");
    }
    return parseLocalEngineReport(report);
  }
}
