/**
 * Converts ButterFence findings into VS Code Diagnostics (squiggly underlines).
 *
 * - CRITICAL / HIGH  → DiagnosticSeverity.Error   (red)
 * - MEDIUM           → DiagnosticSeverity.Warning  (yellow)
 * - LOW              → DiagnosticSeverity.Information (blue)
 */

import * as vscode from 'vscode';
import { ApiFinding } from './api';

export class ButterfenceDiagnostics implements vscode.Disposable {
    private readonly collection: vscode.DiagnosticCollection;

    constructor() {
        this.collection = vscode.languages.createDiagnosticCollection('butterfence');
    }

    /** Set (replace) findings for a specific file URI. */
    setFindings(uri: vscode.Uri, findings: ApiFinding[]): void {
        const diagnostics = findings
            .filter(f => f.file || true)   // include even if file is blank
            .map(f => this._toDiagnostic(f));

        this.collection.set(uri, diagnostics);
    }

    /** Clear all diagnostics. */
    clear(): void {
        this.collection.clear();
    }

    dispose(): void {
        this.collection.dispose();
    }

    // ── Mapping ───────────────────────────────────────────────────────────────

    private _toDiagnostic(finding: ApiFinding): vscode.Diagnostic {
        const line = Math.max(0, (finding.line ?? 1) - 1); // VS Code is 0-indexed
        const range = new vscode.Range(
            new vscode.Position(line, 0),
            new vscode.Position(line, Number.MAX_SAFE_INTEGER)
        );

        const severity = this._mapSeverity(finding.severity);

        const msg = [
            `[ButterFence] ${finding.title}`,
            finding.detail ? `\n${finding.detail}` : '',
            finding.fix    ? `\nFix: ${finding.fix}` : '',
        ].join('').trim();

        const diagnostic = new vscode.Diagnostic(range, msg, severity);
        diagnostic.source = `ButterFence (${finding.severity})`;
        diagnostic.code   = finding.resource || undefined;

        // Severity-based tags
        if (finding.severity === 'LOW') {
            diagnostic.tags = [vscode.DiagnosticTag.Unnecessary];
        }

        return diagnostic;
    }

    private _mapSeverity(severity: string): vscode.DiagnosticSeverity {
        switch (severity.toUpperCase()) {
            case 'CRITICAL':
            case 'HIGH':
                return vscode.DiagnosticSeverity.Error;
            case 'MEDIUM':
                return vscode.DiagnosticSeverity.Warning;
            case 'LOW':
            default:
                return vscode.DiagnosticSeverity.Information;
        }
    }
}
