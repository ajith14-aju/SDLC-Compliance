/** VS Code diagnostic rendering; local and imported results are always advisory. @req REQ-017 */
import * as vscode from "vscode";
import { isAbsolute, relative, resolve, sep } from "node:path";
import {
  diagnosticSpec,
  parseSarifFindings,
  type DiagnosticSpec,
  type Finding,
  type LocalEngineReport
} from "./model.js";

export function createDiagnostics(): vscode.DiagnosticCollection {
  return vscode.languages.createDiagnosticCollection("SDLC Governance");
}

export function setLocalDiagnostics(
  collection: vscode.DiagnosticCollection,
  uri: vscode.Uri,
  workspaceRoot: string,
  report: LocalEngineReport
): number {
  const diagnostics = report.findings
    .filter((finding) => {
      const findingUri = resolveWorkspaceUri(finding.file, workspaceRoot);
      return findingUri !== undefined && samePath(findingUri.fsPath, uri.fsPath);
    })
    .map((finding) => toDiagnostic(diagnosticSpec(finding), uri));

  collection.clear();
  collection.set(uri, diagnostics);
  return diagnostics.length;
}

export function setImportedSarifDiagnostics(
  collection: vscode.DiagnosticCollection,
  findings: readonly Finding[]
): number {
  const groups = new Map<string, { readonly uri: vscode.Uri; readonly items: vscode.Diagnostic[] }>();
  const roots = vscode.workspace.workspaceFolders ?? [];

  for (const finding of findings) {
    const uri = roots
      .map((folder) => resolveWorkspaceUri(finding.file, folder.uri.fsPath))
      .find((candidate) => candidate !== undefined);
    if (uri === undefined) {
      continue;
    }

    const key = uri.toString();
    let group = groups.get(key);
    if (group === undefined) {
      group = { uri, items: [] };
      groups.set(key, group);
    }
    group.items.push(toDiagnostic(diagnosticSpec(finding), uri));
  }

  collection.clear();
  for (const group of groups.values()) {
    collection.set(group.uri, group.items);
  }
  return [...groups.values()].reduce((count, group) => count + group.items.length, 0);
}

export function parseImportedSarif(value: unknown, evidenceFile: string): Finding[] {
  return parseSarifFindings(value, evidenceFile);
}

function toDiagnostic(spec: DiagnosticSpec, uri: vscode.Uri): vscode.Diagnostic {
  const line = spec.line - 1;
  const diagnostic = new vscode.Diagnostic(
    new vscode.Range(line, 0, line, 1),
    spec.message,
    toVscodeSeverity(spec)
  );
  diagnostic.code = {
    value: spec.code,
    target: vscode.Uri.parse(`http://127.0.0.1:8000/docs#/controls/${encodeURIComponent(spec.code)}`)
  };
  diagnostic.source = spec.source;
  diagnostic.relatedInformation = [
    new vscode.DiagnosticRelatedInformation(
      new vscode.Location(uri, new vscode.Range(line, 0, line, 1)),
      spec.authorityLabel
    )
  ];
  return diagnostic;
}

function toVscodeSeverity(spec: DiagnosticSpec): vscode.DiagnosticSeverity {
  switch (spec.severity) {
    case "Error":
      return vscode.DiagnosticSeverity.Error;
    case "Warning":
      return vscode.DiagnosticSeverity.Warning;
    case "Information":
      return vscode.DiagnosticSeverity.Information;
  }
}

function resolveWorkspaceUri(file: string, rootPath: string): vscode.Uri | undefined {
  let filePath: string;
  if (/^file:/i.test(file)) {
    const parsed = vscode.Uri.parse(file);
    if (parsed.scheme !== "file") {
      return undefined;
    }
    filePath = parsed.fsPath;
  } else if (/^[A-Za-z][A-Za-z\d+.-]*:\/\//.test(file)) {
    return undefined;
  } else {
    filePath = isAbsolute(file) ? resolve(file) : resolve(rootPath, file);
  }

  if (!isWithin(rootPath, filePath)) {
    return undefined;
  }
  const uri = vscode.Uri.file(filePath);
  return vscode.workspace.getWorkspaceFolder(uri) === undefined ? undefined : uri;
}

function isWithin(parent: string, child: string): boolean {
  const relativePath = relative(resolve(parent), resolve(child));
  return relativePath === "" ||
    (relativePath !== ".." && !relativePath.startsWith(`..${sep}`) && !isAbsolute(relativePath));
}

function samePath(left: string, right: string): boolean {
  const normalizedLeft = resolve(left);
  const normalizedRight = resolve(right);
  return process.platform === "win32"
    ? normalizedLeft.toLowerCase() === normalizedRight.toLowerCase()
    : normalizedLeft === normalizedRight;
}
