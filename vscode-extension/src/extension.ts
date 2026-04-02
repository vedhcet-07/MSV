/**
 * ButterFence VS Code Extension
 *
 * Provides two commands:
 *   - butterfence.scanFile      : Scan the currently active file
 *   - butterfence.scanWorkspace : Scan the entire workspace (zipped, sent to server)
 *
 * Findings are rendered as VS Code Diagnostics (squiggly underlines) and
 * also displayed in the Output channel and a custom tree view.
 */

import * as vscode from 'vscode';
import { ButterfenceApi, ApiFinding } from './api';
import { ButterfenceDiagnostics } from './diagnostics';
import { FindingsTreeProvider } from './tree';

let outputChannel: vscode.OutputChannel;
let diagnosticsManager: ButterfenceDiagnostics;
let treeProvider: FindingsTreeProvider;
let statusBarItem: vscode.StatusBarItem;

// ---------------------------------------------------------------------------
// Activate
// ---------------------------------------------------------------------------

export function activate(context: vscode.ExtensionContext): void {
    outputChannel = vscode.window.createOutputChannel('ButterFence');
    diagnosticsManager = new ButterfenceDiagnostics();
    treeProvider = new FindingsTreeProvider();

    // Status bar item — shows live scan state
    statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
    statusBarItem.command = 'butterfence.scanFile';
    statusBarItem.text = '$(shield) ButterFence';
    statusBarItem.tooltip = 'Click to scan current file with ButterFence';
    statusBarItem.show();

    // Register tree view for the sidebar
    vscode.window.createTreeView('butterfence.findingsView', {
        treeDataProvider: treeProvider,
        showCollapseAll: true,
    });

    // ── Commands ──────────────────────────────────────────────────────────────

    context.subscriptions.push(
        vscode.commands.registerCommand('butterfence.scanFile', () => scanCurrentFile()),
        vscode.commands.registerCommand('butterfence.scanWorkspace', () => scanWorkspace()),
        vscode.commands.registerCommand('butterfence.clearDiagnostics', () => {
            diagnosticsManager.clear();
            treeProvider.setFindings([]);
            statusBarItem.text = '$(shield) ButterFence';
            outputChannel.appendLine('[ButterFence] Findings cleared.');
        }),
        vscode.commands.registerCommand('butterfence.showOutput', () => {
            outputChannel.show();
        }),
        diagnosticsManager,
        statusBarItem,
    );

    // Auto-scan on save (if configured)
    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument((doc) => {
            const cfg = vscode.workspace.getConfiguration('butterfence');
            if (cfg.get<boolean>('autoScanOnSave')) {
                scanDocument(doc);
            }
        })
    );

    outputChannel.appendLine('[ButterFence] Extension activated. Use Ctrl+Shift+P → "ButterFence: Scan Current File".');
}

// ---------------------------------------------------------------------------
// Deactivate
// ---------------------------------------------------------------------------

export function deactivate(): void {
    diagnosticsManager?.dispose();
}

// ---------------------------------------------------------------------------
// Scan helpers
// ---------------------------------------------------------------------------

async function scanCurrentFile(): Promise<void> {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showWarningMessage('ButterFence: No active editor. Open a file to scan.');
        return;
    }
    await scanDocument(editor.document);
}

async function scanDocument(document: vscode.TextDocument): Promise<void> {
    const cfg = vscode.workspace.getConfiguration('butterfence');
    const mode   = cfg.get<string>('mode', 'remote');
    const apiUrl = cfg.get<string>('apiBaseUrl', 'https://api.butterfence.com');
    const apiKey = cfg.get<string>('apiKey', '') || process.env['BF_API_KEY'] || '';

    if (mode === 'remote' && !apiKey) {
        vscode.window.showWarningMessage(
            'ButterFence: No API key configured. Set butterfence.apiKey in settings or BF_API_KEY in your environment.'
        );
        return;
    }

    const fileName = document.fileName;
    const content  = document.getText();

    setScanning(true);
    outputChannel.appendLine(`\n[ButterFence] Scanning: ${fileName}`);

    try {
        const api = new ButterfenceApi({ baseUrl: apiUrl, apiKey });
        const result = await api.scanContent(fileName, content);

        diagnosticsManager.setFindings(document.uri, result.findings);
        treeProvider.setFindings(result.findings, fileName);

        const critCount = result.findings.filter(f => f.severity === 'CRITICAL').length;
        const highCount = result.findings.filter(f => f.severity === 'HIGH').length;

        logFindings(result.findings);
        updateStatusBar(result.findings.length, critCount, highCount);
        showNotification(result.findings.length, critCount, highCount, fileName);
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        outputChannel.appendLine(`[ButterFence] Error: ${msg}`);
        vscode.window.showErrorMessage(`ButterFence scan failed: ${msg}`);
        setScanning(false);
    }

    setScanning(false);
}

async function scanWorkspace(): Promise<void> {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
        vscode.window.showWarningMessage('ButterFence: No workspace folder open.');
        return;
    }

    const cfg    = vscode.workspace.getConfiguration('butterfence');
    const apiUrl = cfg.get<string>('apiBaseUrl', 'https://api.butterfence.com');
    const apiKey = cfg.get<string>('apiKey', '') || process.env['BF_API_KEY'] || '';

    if (!apiKey) {
        vscode.window.showWarningMessage('ButterFence: No API key configured for workspace scan.');
        return;
    }

    const workspacePath = workspaceFolders[0].uri.fsPath;

    setScanning(true);
    outputChannel.appendLine(`\n[ButterFence] Workspace scan: ${workspacePath}`);

    try {
        const api = new ButterfenceApi({ baseUrl: apiUrl, apiKey });
        const result = await api.scanDirectory(workspacePath);

        // Update diagnostics per unique file
        diagnosticsManager.clear();
        const byFile = groupByFile(result.findings);
        for (const [filePath, findings] of Object.entries(byFile)) {
            const uri = vscode.Uri.file(filePath);
            diagnosticsManager.setFindings(uri, findings);
        }
        treeProvider.setFindings(result.findings, 'Workspace');

        const critCount = result.findings.filter(f => f.severity === 'CRITICAL').length;
        const highCount = result.findings.filter(f => f.severity === 'HIGH').length;

        logFindings(result.findings);
        updateStatusBar(result.findings.length, critCount, highCount);
        vscode.window.showInformationMessage(
            `ButterFence workspace scan complete: ${result.findings.length} findings (${critCount} CRITICAL, ${highCount} HIGH)`
        );
    } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        outputChannel.appendLine(`[ButterFence] Workspace scan error: ${msg}`);
        vscode.window.showErrorMessage(`ButterFence workspace scan failed: ${msg}`);
    }

    setScanning(false);
}

// ---------------------------------------------------------------------------
// UI helpers
// ---------------------------------------------------------------------------

function setScanning(scanning: boolean): void {
    if (scanning) {
        statusBarItem.text = '$(loading~spin) ButterFence scanning...';
    } else {
        statusBarItem.text = '$(shield) ButterFence';
    }
}

function updateStatusBar(total: number, critical: number, high: number): void {
    if (total === 0) {
        statusBarItem.text = '$(shield) ButterFence ✓';
        statusBarItem.backgroundColor = undefined;
    } else if (critical > 0) {
        statusBarItem.text = `$(shield) BF: ${critical}C ${high}H`;
        statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.errorBackground');
    } else if (high > 0) {
        statusBarItem.text = `$(shield) BF: ${high}H`;
        statusBarItem.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
        statusBarItem.text = `$(shield) BF: ${total}`;
        statusBarItem.backgroundColor = undefined;
    }
}

function showNotification(total: number, critical: number, high: number, fileName: string): void {
    const baseName = fileName.split(/[\\/]/).pop() ?? fileName;
    if (total === 0) {
        vscode.window.showInformationMessage(`ButterFence: No findings in ${baseName} ✓`);
    } else if (critical > 0) {
        vscode.window.showErrorMessage(
            `ButterFence: ${critical} CRITICAL finding(s) in ${baseName}. Review the Problems panel.`,
            'Show Output'
        ).then(action => { if (action) { outputChannel.show(); } });
    } else {
        vscode.window.showWarningMessage(
            `ButterFence: ${total} finding(s) in ${baseName} (${high} HIGH).`
        );
    }
}

function logFindings(findings: ApiFinding[]): void {
    if (findings.length === 0) {
        outputChannel.appendLine('[ButterFence] ✓ No findings.');
        return;
    }
    outputChannel.appendLine(`[ButterFence] Found ${findings.length} issue(s):\n`);
    for (const f of findings) {
        const loc = f.file ? ` (${f.file}:${f.line})` : '';
        outputChannel.appendLine(`  [${f.severity}] ${f.title}${loc}`);
        if (f.fix)    { outputChannel.appendLine(`         Fix: ${f.fix}`); }
        if (f.detail) { outputChannel.appendLine(`      Detail: ${f.detail}`); }
    }
}

function groupByFile(findings: ApiFinding[]): Record<string, ApiFinding[]> {
    const result: Record<string, ApiFinding[]> = {};
    for (const f of findings) {
        if (!f.file) { continue; }
        if (!result[f.file]) { result[f.file] = []; }
        result[f.file].push(f);
    }
    return result;
}
