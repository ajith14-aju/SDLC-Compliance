/** Opt-in, reversible, idempotent pre-commit and pre-push hook installer. @req REQ-017 */
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import * as path from "node:path";

const START_MARKER = "# >>> council-sdlc-managed >>>";
const END_MARKER = "# <<< council-sdlc-managed <<<";

export const HOOK_ADVISORY_NOTICE =
  "Local Git hooks run the FAST tier only and are ADVISORY. " +
  "The AUTHORITATIVE block is enforced by the required status check on the server.";

function buildHookBlock(hookName: "pre-commit" | "pre-push"): string {
  return [
    START_MARKER,
    `# Council SDLC (${hookName}) — FAST tier advisory check only; authoritative gate runs in CI.`,
    "if command -v sdlc >/dev/null 2>&1; then",
    "  sdlc check --base HEAD --head HEAD --json >/dev/null || echo 'SDLC advisory: findings detected (authoritative gate runs on server).'",
    "fi",
    END_MARKER
  ].join("\n");
}

function stripManagedBlock(content: string): string {
  const pattern = new RegExp(
    `\\r?\\n?${START_MARKER}[\\s\\S]*?${END_MARKER}\\r?\\n?`,
    "g"
  );
  return content.replace(pattern, "\n").trim();
}

export function installGitHooks(gitDir: string): readonly string[] {
  const hooksDir = path.join(gitDir, "hooks");
  mkdirSync(hooksDir, { recursive: true });
  const installed: string[] = [];

  for (const hookName of ["pre-commit", "pre-push"] as const) {
    const hookPath = path.join(hooksDir, hookName);
    const existing = existsSync(hookPath) ? readFileSync(hookPath, "utf8") : "#!/bin/sh";
    const cleaned = stripManagedBlock(existing);
    const header = cleaned.startsWith("#!") ? cleaned : `#!/bin/sh\n${cleaned}`;
    const next = `${header.trimEnd()}\n\n${buildHookBlock(hookName)}\n`;
    writeFileSync(hookPath, next, { encoding: "utf8", mode: 0o755 });
    installed.push(hookPath);
  }
  return installed;
}

export function uninstallGitHooks(gitDir: string): readonly string[] {
  const hooksDir = path.join(gitDir, "hooks");
  const modified: string[] = [];

  for (const hookName of ["pre-commit", "pre-push"] as const) {
    const hookPath = path.join(hooksDir, hookName);
    if (!existsSync(hookPath)) {
      continue;
    }
    const existing = readFileSync(hookPath, "utf8");
    if (!existing.includes(START_MARKER)) {
      continue;
    }
    const cleaned = stripManagedBlock(existing);
    if (cleaned === "#!/bin/sh" || cleaned === "") {
      unlinkSync(hookPath);
    } else {
      writeFileSync(hookPath, `${cleaned}\n`, { encoding: "utf8", mode: 0o755 });
    }
    modified.push(hookPath);
  }
  return modified;
}
