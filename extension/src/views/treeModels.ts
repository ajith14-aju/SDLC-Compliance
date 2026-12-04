/** Pure TreeView data models for the 5 SDLC Governance views. @req REQ-017 */
import type { DiagnosticFinding } from "../client/apiClient.js";
import type { components } from "../client/schema.js";
import { UI_STRINGS } from "../l10n/strings.js";

export type GateStageKey =
  | "requirements"
  | "design"
  | "code"
  | "testSecurity"
  | "cicd"
  | "release";

export type GateIconState = "pass" | "warn" | "block";

export interface GateStageNodeModel {
  readonly key: GateStageKey;
  readonly label: string;
  readonly state: GateIconState;
  readonly unmetControls: readonly {
    readonly controlId: string;
    readonly title: string;
    readonly evidenceLocator: string | undefined;
  }[];
}

export type FindingsGroupBy = "stage" | "control" | "severity";

export interface FindingsGroupNodeModel {
  readonly groupKey: string;
  readonly items: readonly DiagnosticFinding[];
}

export interface ExceptionBucketModel {
  readonly bucket: "Active" | "Expiring Soon" | "Expired";
  readonly items: readonly components["schemas"]["ExceptionItem"][];
}

export interface CouncilRunActivity {
  readonly jobId: string;
  readonly council: string;
  readonly round: number;
  readonly maxRounds: number;
  readonly budgetUsedUsd: number;
  readonly escalationCount: number;
  readonly status: "running" | "completed" | "escalated";
  readonly message: string;
}

const STAGE_ORDER: readonly { readonly key: GateStageKey; readonly label: string; readonly stages: readonly string[] }[] = [
  { key: "requirements", label: UI_STRINGS.stages.requirements, stages: ["requirements"] },
  { key: "design", label: UI_STRINGS.stages.design, stages: ["design"] },
  { key: "code", label: UI_STRINGS.stages.code, stages: ["code", "development"] },
  { key: "testSecurity", label: UI_STRINGS.stages.testSecurity, stages: ["testing", "security"] },
  { key: "cicd", label: UI_STRINGS.stages.cicd, stages: ["cicd"] },
  { key: "release", label: UI_STRINGS.stages.release, stages: ["release", "audit"] }
];

export function buildGateStageModels(
  findings: readonly DiagnosticFinding[],
  controls: readonly components["schemas"]["GateControlStatus"][]
): GateStageNodeModel[] {
  return STAGE_ORDER.map((stageDef) => {
    const stageFindings = findings.filter((f) => stageDef.stages.includes(f.stage) && f.status === "open");
    const hasBlock = stageFindings.some((f) => f.gate_action === "Block");
    const hasWarn = stageFindings.some((f) => f.gate_action === "Warn");
    const state: GateIconState = hasBlock ? "block" : hasWarn ? "warn" : "pass";

    const unmetFromFindings = stageFindings.map((f) => ({
      controlId: f.control_id,
      title: f.message,
      evidenceLocator: f.file ?? undefined
    }));
    const unmetFromControls =
      stageDef.key === "release"
        ? controls
            .filter((c) => !c.passed)
            .map((c) => ({
              controlId: c.control_id,
              title: c.title,
              evidenceLocator: c.evidence_refs[0]
            }))
        : [];

    return {
      key: stageDef.key,
      label: stageDef.label,
      state,
      unmetControls: [...unmetFromFindings, ...unmetFromControls]
    };
  });
}

export function groupAndFilterFindings(
  findings: readonly DiagnosticFinding[],
  groupBy: FindingsGroupBy,
  searchQuery: string
): FindingsGroupNodeModel[] {
  const q = searchQuery.trim().toLowerCase();
  const filtered = findings.filter(
    (f) =>
      !q ||
      f.control_id.toLowerCase().includes(q) ||
      f.message.toLowerCase().includes(q) ||
      f.stage.toLowerCase().includes(q) ||
      (f.file ?? "").toLowerCase().includes(q)
  );

  const groups = new Map<string, DiagnosticFinding[]>();
  for (const f of filtered) {
    const key =
      groupBy === "control" ? f.control_id : groupBy === "severity" ? f.severity : f.stage;
    const list = groups.get(key) ?? [];
    list.push(f);
    groups.set(key, list);
  }

  return [...groups.entries()].map(([groupKey, items]) => ({ groupKey, items }));
}

export function bucketExceptions(
  exceptions: readonly components["schemas"]["ExceptionItem"][],
  nowMs: number = Date.now()
): ExceptionBucketModel[] {
  const active: components["schemas"]["ExceptionItem"][] = [];
  const expiringSoon: components["schemas"]["ExceptionItem"][] = [];
  const expired: components["schemas"]["ExceptionItem"][] = [];
  const soonWindowMs = 48 * 60 * 60 * 1000;

  for (const exc of exceptions) {
    const expMs = Date.parse(exc.expires_at);
    if (Number.isNaN(expMs) || expMs <= nowMs) {
      expired.push(exc);
    } else if (expMs - nowMs <= soonWindowMs) {
      expiringSoon.push(exc);
    } else {
      active.push(exc);
    }
  }

  return [
    { bucket: UI_STRINGS.exceptionBuckets.active, items: active },
    { bucket: UI_STRINGS.exceptionBuckets.expiringSoon, items: expiringSoon },
    { bucket: UI_STRINGS.exceptionBuckets.expired, items: expired }
  ];
}
