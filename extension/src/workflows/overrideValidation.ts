/** Pure override & break-glass validation (separation of duty on principal IDs). @req REQ-011 @req REQ-014 */

export interface ApproverCandidate {
  readonly principalId: string;
  readonly principalType: "human" | "service_account" | "bot" | "unresolved";
  readonly displayName: string;
}

export interface OverrideValidationResult {
  readonly valid: boolean;
  readonly reason?: string;
}

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

export function validateOverrideSelection(params: {
  readonly authorPrincipalId: string;
  readonly approver: ApproverCandidate;
  readonly reason: string;
  readonly expiryDays: number;
  readonly maxExpiryDays?: number;
}): OverrideValidationResult {
  const maxDays = params.maxExpiryDays ?? 90;
  if (params.reason.trim().length < 5) {
    return { valid: false, reason: "Override reason must be at least 5 characters." };
  }
  if (!Number.isInteger(params.expiryDays) || params.expiryDays < 1 || params.expiryDays > maxDays) {
    return {
      valid: false,
      reason: `Expiry must be between 1 and ${String(maxDays)} days.`
    };
  }
  if (
    EMAIL_RE.test(params.authorPrincipalId) ||
    EMAIL_RE.test(params.approver.principalId)
  ) {
    return {
      valid: false,
      reason: "Identity keys must be verified principal IDs, never email addresses."
    };
  }
  if (params.approver.principalType !== "human") {
    return {
      valid: false,
      reason: "Bots and service accounts can never approve policy exceptions."
    };
  }
  if (params.approver.principalId === params.authorPrincipalId) {
    return {
      valid: false,
      reason: "Separation of duty violation: author cannot approve their own exception."
    };
  }
  return { valid: true };
}

export interface BreakGlassOfflineEntry {
  readonly id: string;
  readonly controlId: string;
  readonly reason: string;
  readonly requestedBy: string;
  readonly requestedAt: string;
  readonly reconciled: boolean;
}

export class BreakGlassQueue {
  private readonly entries: BreakGlassOfflineEntry[] = [];

  recordOffline(entry: Omit<BreakGlassOfflineEntry, "reconciled">): BreakGlassOfflineEntry {
    const full: BreakGlassOfflineEntry = { ...entry, reconciled: false };
    this.entries.push(full);
    return full;
  }

  pending(): readonly BreakGlassOfflineEntry[] {
    return this.entries.filter((e) => !e.reconciled);
  }

  async reconcileAll(
    submitToEngine: (entry: BreakGlassOfflineEntry) => Promise<void>
  ): Promise<number> {
    let count = 0;
    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      if (!entry || entry.reconciled) {
        continue;
      }
      await submitToEngine(entry);
      this.entries[i] = { ...entry, reconciled: true };
      count += 1;
    }
    return count;
  }
}
