// Shared TypeScript types for the ButterFence Cloud dashboard

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type ScanType = 'iac' | 'iam' | 'code'
export type LLMProvider = 'bedrock' | 'groq' | 'gemini' | 'grok' | 'anthropic'

export interface CloudFinding {
    id?: number
    type: ScanType
    severity: Severity
    resource: string
    title: string
    detail: string
    cvss: number
    fix: string
    file?: string
    line?: number
    created_at?: string
    scan_session?: string
}

export interface ScanAllResult {
    code: CloudFinding[]
    iac: CloudFinding[]
    iam: CloudFinding[]
    total: number
    elapsed_ms: number
}

export interface GraphNode {
    id: string
    label: string
    type: 'file' | 'iam_role' | 'resource'
    color: 'red' | 'orange' | 'yellow' | 'green' | 'grey'
    findings: CloudFinding[]
}

export interface GraphEdge {
    source: string
    target: string
    label: string
}

export interface GraphData {
    nodes: GraphNode[]
    edges: GraphEdge[]
}

export interface OrgPolicy {
    org_name?: string
    language?: string
    banned_patterns?: string[]
    approved_libraries?: string[]
    custom_rules?: Array<{
        name: string
        files: string
        pattern: string
        severity: Severity
    }>
    severity_overrides?: Record<string, Severity>
    coding_style_notes?: string
}

export interface AuthUser {
    id: string
    email: string
}

// ── Code Fix (Phase 3) ───────────────────────────────────────────────────────

export interface CodeFixFinding {
    rule_id: string
    message: string
    severity: string
    start_line: number
    end_line: number
    detail?: string
}

export interface CodeEdit {
    path: string
    start_line: number
    end_line: number
    replacement: string
}

export interface CodeFixRequest {
    file_path: string
    file_content: string
    findings: CodeFixFinding[]
}

export interface CodeFixResponse {
    summary: string
    rationale: string
    edits: CodeEdit[]
    policy_references: string[]
    dry_run: boolean
}

// ── Full Repo Scan (Phase 5) ─────────────────────────────────────────────────

export interface RepoScanSummary {
    critical: number
    high: number
    medium: number
    low: number
    code_count: number
    iac_count: number
    iam_count: number
    total: number
}

export interface RepoScanResponse {
    scan_id: string
    code_findings: CloudFinding[]
    iac_findings: CloudFinding[]
    iam_findings: CloudFinding[]
    summary: RepoScanSummary
    elapsed_ms: number
}
