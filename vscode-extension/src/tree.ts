/**
 * Tree view provider for the ButterFence sidebar panel.
 * Shows findings grouped by severity with icons.
 */

import * as vscode from 'vscode';
import { ApiFinding } from './api';

// ---------------------------------------------------------------------------
// Tree items
// ---------------------------------------------------------------------------

class SeverityGroupItem extends vscode.TreeItem {
    constructor(
        public readonly severity: string,
        public readonly findings: ApiFinding[],
    ) {
        super(
            `${_severityIcon(severity)} ${severity} (${findings.length})`,
            vscode.TreeItemCollapsibleState.Expanded
        );
        this.iconPath   = new vscode.ThemeIcon(_vsCodeIcon(severity), _severityColor(severity));
        this.contextValue = 'severityGroup';
    }
}

class FindingItem extends vscode.TreeItem {
    constructor(public readonly finding: ApiFinding) {
        const loc = finding.file
            ? ` — ${_shortPath(finding.file)}:${finding.line}`
            : '';
        super(finding.title + loc, vscode.TreeItemCollapsibleState.None);

        this.tooltip      = [finding.title, finding.detail, finding.fix && `Fix: ${finding.fix}`]
                                .filter(Boolean).join('\n');
        this.description  = finding.resource;
        this.iconPath     = new vscode.ThemeIcon(_vsCodeIcon(finding.severity), _severityColor(finding.severity));
        this.contextValue = 'finding';

        // Jump to file on click
        if (finding.file) {
            this.command = {
                command: 'vscode.open',
                title: 'Open File',
                arguments: [
                    vscode.Uri.file(finding.file),
                    { selection: new vscode.Range(
                        Math.max(0, (finding.line ?? 1) - 1), 0,
                        Math.max(0, (finding.line ?? 1) - 1), 0
                    )},
                ],
            };
        }
    }
}

// ---------------------------------------------------------------------------
// Provider
// ---------------------------------------------------------------------------

type TreeNode = SeverityGroupItem | FindingItem;

export class FindingsTreeProvider implements vscode.TreeDataProvider<TreeNode> {
    private _findings: ApiFinding[] = [];
    private _source   = '';

    private readonly _onDidChangeTreeData = new vscode.EventEmitter<TreeNode | undefined | null>();
    readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

    setFindings(findings: ApiFinding[], source: string): void {
        this._findings = findings;
        this._source   = source;
        this._onDidChangeTreeData.fire(undefined);
    }

    getTreeItem(element: TreeNode): vscode.TreeItem {
        return element;
    }

    getChildren(element?: TreeNode): TreeNode[] {
        if (!element) {
            // Root — group by severity
            const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
            const groups: TreeNode[] = [];
            for (const sev of order) {
                const inGroup = this._findings.filter(f => f.severity.toUpperCase() === sev);
                if (inGroup.length > 0) {
                    groups.push(new SeverityGroupItem(sev, inGroup));
                }
            }
            return groups;
        }

        if (element instanceof SeverityGroupItem) {
            return element.findings.map(f => new FindingItem(f));
        }

        return [];
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function _severityIcon(severity: string): string {
    switch (severity.toUpperCase()) {
        case 'CRITICAL': return '🔴';
        case 'HIGH':     return '🟠';
        case 'MEDIUM':   return '🟡';
        case 'LOW':      return '🔵';
        default:         return '⚪';
    }
}

function _vsCodeIcon(severity: string): string {
    switch (severity.toUpperCase()) {
        case 'CRITICAL': return 'error';
        case 'HIGH':     return 'warning';
        case 'MEDIUM':   return 'info';
        default:         return 'circle-outline';
    }
}

function _severityColor(severity: string): vscode.ThemeColor {
    switch (severity.toUpperCase()) {
        case 'CRITICAL': return new vscode.ThemeColor('errorForeground');
        case 'HIGH':     return new vscode.ThemeColor('editorWarning.foreground');
        case 'MEDIUM':   return new vscode.ThemeColor('editorInfo.foreground');
        default:         return new vscode.ThemeColor('disabledForeground');
    }
}

function _shortPath(filePath: string): string {
    const parts = filePath.replace(/\\/g, '/').split('/');
    return parts.length > 2 ? `.../${parts.slice(-2).join('/')}` : filePath;
}
