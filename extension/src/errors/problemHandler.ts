/** Central problem+json error mapper for the IDE client. @req REQ-017 */
import * as vscode from "vscode";
import { ApiProblemError } from "../client/apiClient.js";
import { formatProblemMessage, isProblemDetails } from "./problemFormat.js";

export { formatProblemMessage, isProblemDetails };

export function handleApiError(
  error: unknown,
  output?: vscode.OutputChannel
): string {
  let message: string;
  if (error instanceof ApiProblemError) {
    message = formatProblemMessage(error.problem);
  } else if (isProblemDetails(error)) {
    message = formatProblemMessage(error);
  } else if (error instanceof Error) {
    message = `SDLC Governance error: ${error.message}`;
  } else {
    message = "SDLC Governance encountered an unexpected error.";
  }

  output?.appendLine(message);
  void vscode.window.showErrorMessage(message);
  return message;
}
