// @req REQ-017
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

interface ExtensionManifest {
  readonly name: string;
  readonly publisher: string;
  readonly engines: { readonly vscode: string };
  readonly activationEvents: readonly string[];
  readonly capabilities: {
    readonly untrustedWorkspaces: { readonly supported: boolean | string };
  };
  readonly contributes: {
    readonly commands: readonly { readonly command: string; readonly title: string }[];
    readonly configuration: { readonly properties: Record<string, unknown> };
    readonly viewsContainers: { readonly activitybar: readonly { readonly id: string; readonly title: string }[] };
    readonly chatParticipants: readonly { readonly id: string }[];
    readonly languageModelTools: readonly { readonly name: string }[];
    readonly mcpServerDefinitionProviders: readonly { readonly id: string }[];
    readonly menus: Record<string, unknown>;
    readonly keybindings: readonly { readonly command: string }[];
    readonly walkthroughs: readonly { readonly id: string; readonly steps: readonly unknown[] }[];
  };
}

describe("extension manifest", () => {
  it("declares ADR-001 baseline, activation events, restricted mode, and all contributions", () => {
    const manifest = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8")
    ) as ExtensionManifest;

    expect(manifest.name).toBe("council-sdlc");
    expect(manifest.publisher).toBe("sdlc-publisher-placeholder");
    expect(manifest.engines.vscode).toBe("^1.101.0");
    expect(manifest.activationEvents).toEqual([
      "workspaceContains:.sdlc/config.yaml",
      "onStartupFinished"
    ]);
    expect(manifest.capabilities.untrustedWorkspaces.supported).toBe("limited");
    expect(manifest.contributes.viewsContainers.activitybar[0]?.title).toBe("SDLC Governance");
    expect(manifest.contributes.chatParticipants.length).toBeGreaterThanOrEqual(1);
    expect(manifest.contributes.languageModelTools.length).toBeGreaterThanOrEqual(3);
    expect(manifest.contributes.mcpServerDefinitionProviders.length).toBeGreaterThanOrEqual(1);
    expect(manifest.contributes.keybindings.length).toBeGreaterThanOrEqual(1);
    expect(manifest.contributes.walkthroughs[0]?.steps.length).toBe(3);

    const props = manifest.contributes.configuration.properties;
    expect(props["sdlc.engineMode"]).toBeDefined();
    expect(props["sdlc.engineUrl"]).toBeDefined();
    expect(props["sdlc.failBehavior"]).toBeDefined();
    expect(props["sdlc.dataClassification"]).toBeDefined();
    expect(props["sdlc.egress.thirdPartyAgents"]).toBeDefined();
    expect(props["sdlc.enforcement.onSave"]).toBeDefined();
    expect(props["sdlc.catalog.path"]).toBeDefined();
    expect(props["sdlc.mtls.certPath"]).toBeDefined();
    expect(props["sdlc.telemetry.enabled"]).toBeDefined();
  });
});
