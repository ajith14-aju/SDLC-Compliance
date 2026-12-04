/** Typed configuration reader for sdlc.* extension settings. @req REQ-017 */
import * as vscode from "vscode";

export type EngineModeSetting = "local" | "server" | "modelB";
export type FailBehaviorSetting = "block" | "warn" | "failOpenAdvisory";
export type DataClassificationSetting = "public" | "internal" | "sensitive" | "unsure";
export type ThirdPartyAgentEgressSetting = "off" | "minimal" | "snippetsNonSensitive";
export type OnSaveEnforcementSetting = "off" | "fast";
export type LocalEngineRuntimeSetting = "process" | "docker";

export interface SdlcExtensionSettings {
  readonly engineMode: EngineModeSetting;
  readonly engineUrl: string;
  readonly failBehavior: FailBehaviorSetting;
  readonly dataClassification: DataClassificationSetting;
  readonly thirdPartyAgentsEgress: ThirdPartyAgentEgressSetting;
  readonly onSaveEnforcement: OnSaveEnforcementSetting;
  readonly catalogPath: string;
  readonly mtlsCertPath: string;
  readonly mtlsKeyPath: string;
  readonly localEngineRuntime: LocalEngineRuntimeSetting;
  readonly localEngineExecutable: string;
  readonly localEngineDockerImage: string;
  readonly telemetryEnabled: boolean;
  readonly maxDiagnosticsPerFile: number;
  readonly diagnosticsDebounceMs: number;
}

export function readSdlcSettings(
  config: vscode.WorkspaceConfiguration = vscode.workspace.getConfiguration("sdlc")
): SdlcExtensionSettings {
  return {
    engineMode: config.get<EngineModeSetting>("engineMode", "local"),
    engineUrl: config.get<string>("engineUrl", "http://127.0.0.1:8000"),
    failBehavior: config.get<FailBehaviorSetting>("failBehavior", "warn"),
    dataClassification: config.get<DataClassificationSetting>("dataClassification", "unsure"),
    thirdPartyAgentsEgress: config.get<ThirdPartyAgentEgressSetting>(
      "egress.thirdPartyAgents",
      "minimal"
    ),
    onSaveEnforcement: config.get<OnSaveEnforcementSetting>("enforcement.onSave", "fast"),
    catalogPath: config.get<string>("catalog.path", "catalog"),
    mtlsCertPath: config.get<string>("mtls.certPath", ""),
    mtlsKeyPath: config.get<string>("mtls.keyPath", ""),
    localEngineRuntime: config.get<LocalEngineRuntimeSetting>("localEngine.runtime", "process"),
    localEngineExecutable: config.get<string>("localEngine.executable", "python"),
    localEngineDockerImage: config.get<string>(
      "localEngine.dockerImage",
      "ghcr.io/sdlc-governance/engine:latest"
    ),
    telemetryEnabled: config.get<boolean>("telemetry.enabled", false),
    maxDiagnosticsPerFile: config.get<number>("diagnostics.maxPerFile", 50),
    diagnosticsDebounceMs: config.get<number>("diagnostics.debounceMs", 250)
  };
}
