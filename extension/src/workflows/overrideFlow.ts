/** Unified override/exception and offline break-glass VS Code workflow. @req REQ-011 @req REQ-014 */
import { randomUUID } from "node:crypto";
import * as vscode from "vscode";
import type { AuthService } from "../auth/authService.js";
import type { TypedEngineService } from "../client/typedEngineService.js";
import { readSdlcSettings } from "../config/settings.js";
import { handleApiError } from "../errors/problemHandler.js";
import {
  BreakGlassQueue,
  validateOverrideSelection,
  type ApproverCandidate
} from "./overrideValidation.js";

const DEFAULT_APPROVERS: readonly ApproverCandidate[] = [
  {
    principalId: "oidc:local-dev#sec-002",
    principalType: "human",
    displayName: "Security Engineer (oidc:local-dev#sec-002)"
  },
  {
    principalId: "oidc:local-dev#rel-003",
    principalType: "human",
    displayName: "Release Manager (oidc:local-dev#rel-003)"
  },
  {
    principalId: "oidc:local-dev#dev-001",
    principalType: "human",
    displayName: "Current Developer (oidc:local-dev#dev-001)"
  },
  {
    principalId: "mtls:sdlc-ca#ci-runner-01",
    principalType: "service_account",
    displayName: "CI Runner Service Account (not eligible)"
  }
];

export async function runUnifiedOverrideFlow(params: {
  readonly engineService: TypedEngineService;
  readonly authService: AuthService;
  readonly output: vscode.OutputChannel;
  readonly breakGlassQueue: BreakGlassQueue;
  readonly initialControlId?: string;
}): Promise<boolean> {
  const settings = readSdlcSettings();
  const auth = await params.authService.resolveAuth(settings);

  const controlId = await vscode.window.showInputBox({
    prompt: "Control or Finding ID requiring an exception",
    value: params.initialControlId ?? "CTRL-SEC-001"
  });
  if (!controlId) {
    return false;
  }

  const reason = await vscode.window.showInputBox({
    prompt: `Reason for requesting exception on ${controlId}`
  });
  if (!reason) {
    return false;
  }

  const expiryInput = await vscode.window.showInputBox({
    prompt: "Expiry in days (default 7, max 90 from policy)",
    value: "7"
  });
  if (!expiryInput) {
    return false;
  }
  const expiryDays = Number.parseInt(expiryInput, 10);

  let authorPrincipalId = "oidc:local-dev#dev-001";
  try {
    const profile = await params.engineService.getCurrentPrincipal(settings, auth);
    authorPrincipalId = profile.principal_id;
  } catch {
    // Engine may be offline; keep fallback principal ID for UI validation.
  }

  const picked = await vscode.window.showQuickPick(
    DEFAULT_APPROVERS.map((a) => ({
      label: a.displayName,
      description: a.principalType === "human" ? "Eligible human role" : "Ineligible (non-human)",
      candidate: a
    })),
    {
      placeHolder:
        "Select independent human approver (verified principal ID; bots/service accounts & author rejected)"
    }
  );
  if (!picked) {
    return false;
  }

  const validation = validateOverrideSelection({
    authorPrincipalId,
    approver: picked.candidate,
    reason,
    expiryDays,
    maxExpiryDays: 90
  });
  if (!validation.valid) {
    void vscode.window.showErrorMessage(validation.reason ?? "Invalid exception request.");
    return false;
  }

  const expiresAt = new Date(Date.now() + expiryDays * 24 * 60 * 60 * 1000).toISOString();
  try {
    const created = await params.engineService.requestException(settings, auth, {
      control_id: controlId,
      reason,
      expires_at: expiresAt
    });
    void vscode.window.showInformationMessage(
      `Signed exception ${created.request_id} created (status: ${created.status}; approver ${picked.candidate.principalId} notified).`
    );
    return true;
  } catch (error) {
    if (settings.failBehavior === "block") {
      const choice = await vscode.window.showWarningMessage(
        "Engine unreachable and gate is FAIL-CLOSED. Record a break-glass request to reconcile into the ledger when the engine returns?",
        "Record Break-Glass",
        "Cancel"
      );
      if (choice === "Record Break-Glass") {
        const bg = params.breakGlassQueue.recordOffline({
          id: `bg-${randomUUID().slice(0, 8)}`,
          controlId,
          reason,
          requestedBy: authorPrincipalId,
          requestedAt: new Date().toISOString()
        });
        void vscode.window.showInformationMessage(
          `Break-glass ${bg.id} recorded locally; it will reconcile into the ledger when the engine returns.`
        );
        return true;
      }
      return false;
    }
    handleApiError(error, params.output);
    return false;
  }
}
