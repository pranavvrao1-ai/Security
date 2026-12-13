import * as vscode from "vscode";
import { scanTextWithCustomRules } from "@vibeshield/security-rules";

/**
 * VibeShield VS Code Extension.
 * Runs deterministic local security rules in-editor without silently uploading source code.
 */
export function activate(context: vscode.ExtensionContext): void {
  const collection = vscode.languages.createDiagnosticCollection("vibeshield");
  context.subscriptions.push(collection);

  const scanDoc = (doc: vscode.TextDocument) => {
    if (doc.uri.scheme !== "file") return;
    const matches = scanTextWithCustomRules(doc.fileName, doc.getText());
    const diags = matches.map((m) => {
      const lineIdx = Math.max(0, m.line - 1);
      const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
      const sev =
        m.rule.severity === "critical" || m.rule.severity === "high"
          ? vscode.DiagnosticSeverity.Error
          : vscode.DiagnosticSeverity.Warning;
      const d = new vscode.Diagnostic(
        range,
        `[${m.rule.id}] ${m.rule.title} — ${m.rule.recommendedRemediation}`,
        sev
      );
      d.source = "VibeShield";
      return d;
    });
    collection.set(doc.uri, diags);
  };

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(scanDoc),
    vscode.workspace.onDidSaveTextDocument(scanDoc),
    vscode.commands.registerCommand("vibeshield.scanActiveFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        scanDoc(editor.document);
        vscode.window.showInformationMessage("VibeShield local file scan complete.");
      }
    })
  );

  if (vscode.window.activeTextEditor) {
    scanDoc(vscode.window.activeTextEditor.document);
  }
}

export function deactivate(): void {}
