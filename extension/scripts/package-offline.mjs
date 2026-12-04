/**
 * Build an offline .vsix bundle that embeds the Python engine sidecar and catalog
 * for air-gapped Model A environments.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { execSync } from "node:child_process";

const extDir = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(extDir, "..");
const sidecarDir = path.join(extDir, "sidecar");

fs.rmSync(sidecarDir, { recursive: true, force: true });
fs.mkdirSync(sidecarDir, { recursive: true });

fs.cpSync(path.join(repoRoot, "engine", "app"), path.join(sidecarDir, "engine", "app"), {
  recursive: true
});
fs.copyFileSync(
  path.join(repoRoot, "engine", "pyproject.toml"),
  path.join(sidecarDir, "engine", "pyproject.toml")
);
fs.cpSync(path.join(repoRoot, "catalog"), path.join(sidecarDir, "catalog"), {
  recursive: true
});

try {
  execSync("npx vsce package --no-dependencies -o council-sdlc-offline.vsix", {
    cwd: extDir,
    stdio: "inherit"
  });
} finally {
  fs.rmSync(sidecarDir, { recursive: true, force: true });
}
