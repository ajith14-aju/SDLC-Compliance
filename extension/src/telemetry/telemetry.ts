/** Opt-in telemetry guard; OFF by default and never transmits code. @req REQ-017 */
import * as vscode from "vscode";

export interface TelemetryEvent {
  readonly name: string;
  readonly properties?: Readonly<Record<string, string | number | boolean>>;
}

export class GovernanceTelemetry {
  constructor(
    private readonly isExtensionTelemetryEnabled: () => boolean,
    private readonly output?: vscode.OutputChannel
  ) {}

  isEnabled(): boolean {
    return vscode.env.isTelemetryEnabled && this.isExtensionTelemetryEnabled();
  }

  recordEvent(event: TelemetryEvent): void {
    if (!this.isEnabled()) {
      return;
    }
    const safeProps = event.properties ? JSON.stringify(event.properties) : "{}";
    this.output?.appendLine(`[telemetry] ${event.name} ${safeProps}`);
  }
}
