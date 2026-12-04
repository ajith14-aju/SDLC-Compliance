// @req REQ-011 @req REQ-014 @req REQ-017
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { suggestReqIdFromGitContext, validateCommitMessage } from "../src/git/commitHelper.js";
import { installGitHooks, uninstallGitHooks } from "../src/git/hooks.js";
import { formatGovernanceStatusBar } from "../src/git/statusFormat.js";
import { bucketExceptions } from "../src/views/treeModels.js";
import {
  BreakGlassQueue,
  validateOverrideSelection
} from "../src/workflows/overrideValidation.js";

describe("Git DevEx workflow", () => {
  it("rejects author == approver, email IDs, and bots/service accounts in override UI", () => {
    const selfAttempt = validateOverrideSelection({
      authorPrincipalId: "oidc:local-dev#dev-001",
      approver: {
        principalId: "oidc:local-dev#dev-001",
        principalType: "human",
        displayName: "Self"
      },
      reason: "Urgent hotfix",
      expiryDays: 7
    });
    expect(selfAttempt.valid).toBe(false);
    expect(selfAttempt.reason).toContain("author cannot approve");

    const botAttempt = validateOverrideSelection({
      authorPrincipalId: "oidc:local-dev#dev-001",
      approver: {
        principalId: "mtls:sdlc-ca#ci-runner-01",
        principalType: "service_account",
        displayName: "CI Bot"
      },
      reason: "Urgent hotfix",
      expiryDays: 7
    });
    expect(botAttempt.valid).toBe(false);

    const emailAttempt = validateOverrideSelection({
      authorPrincipalId: "dev@example.com",
      approver: {
        principalId: "oidc:local-dev#sec-002",
        principalType: "human",
        displayName: "Sec"
      },
      reason: "Urgent hotfix",
      expiryDays: 7
    });
    expect(emailAttempt.valid).toBe(false);

    const valid = validateOverrideSelection({
      authorPrincipalId: "oidc:local-dev#dev-001",
      approver: {
        principalId: "oidc:local-dev#sec-002",
        principalType: "human",
        displayName: "Sec"
      },
      reason: "Approved remediation window",
      expiryDays: 7
    });
    expect(valid.valid).toBe(true);
  });

  it("shows expired exceptions in the Expired bucket", () => {
    const now = Date.parse("2026-12-03T12:00:00Z");
    const buckets = bucketExceptions(
      [
        {
          request_id: "exc-expired",
          control_id: "CTRL-SEC-001",
          finding_id: null,
          requested_by: "oidc:local-dev#dev-001",
          approver_id: "oidc:local-dev#sec-002",
          reason: "Window elapsed",
          expires_at: "2026-12-02T12:00:00Z",
          status: "expired",
          evidence_ref: "sha256:" + "a".repeat(64),
          effective: false
        }
      ],
      now
    );
    const expiredBucket = buckets.find((b) => b.bucket === "Expired");
    expect(expiredBucket?.items).toHaveLength(1);
    expect(expiredBucket?.items[0]?.status).toBe("expired");
  });

  it("installs and uninstalls pre-commit and pre-push hooks idempotently", () => {
    const tempRoot = mkdtempSync(path.join(tmpdir(), "sdlc-hooks-"));
    try {
      const gitDir = path.join(tempRoot, ".git");
      mkdirSync(path.join(gitDir, "hooks"), { recursive: true });
      const preCommitPath = path.join(gitDir, "hooks", "pre-commit");
      writeFileSync(preCommitPath, "#!/bin/sh\necho 'user hook'\n", "utf8");

      installGitHooks(gitDir);
      const afterFirstInstall = readFileSync(preCommitPath, "utf8");
      expect(afterFirstInstall).toContain("echo 'user hook'");
      expect(afterFirstInstall).toContain("council-sdlc-managed");

      // Idempotent second install
      installGitHooks(gitDir);
      expect(readFileSync(preCommitPath, "utf8")).toBe(afterFirstInstall);

      // Uninstall preserves user hook and removes managed block idempotently
      uninstallGitHooks(gitDir);
      const afterUninstall = readFileSync(preCommitPath, "utf8");
      expect(afterUninstall).toContain("echo 'user hook'");
      expect(afterUninstall).not.toContain("council-sdlc-managed");
      expect(uninstallGitHooks(gitDir)).toEqual([]);
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  });

  it("formats status bar without 'gate passed' in local mode, validates commits, and reconciles break-glass", async () => {
    const status = formatGovernanceStatusBar([], "local", "advisory");
    expect(status).toBe("SDLC: PASS | WARN 0 | BLOCK 0 (local, advisory)");
    expect(status.toLowerCase()).not.toContain("gate passed");

    expect(validateCommitMessage("feat(api): add gate\n\nREQ-014").valid).toBe(true);
    expect(validateCommitMessage("bad commit").valid).toBe(false);
    expect(suggestReqIdFromGitContext("feat/REQ-014-auth", "", "")).toBe("REQ-014");

    const queue = new BreakGlassQueue();
    queue.recordOffline({
      id: "bg-1",
      controlId: "CTRL-SEC-001",
      reason: "Engine down",
      requestedBy: "oidc:local-dev#dev-001",
      requestedAt: "2026-12-03T12:00:00Z"
    });
    expect(queue.pending()).toHaveLength(1);
    const reconciled = await queue.reconcileAll(() => Promise.resolve());
    expect(reconciled).toBe(1);
    expect(queue.pending()).toHaveLength(0);
  });
});
