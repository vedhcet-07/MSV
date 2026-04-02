/**
 * Typed API wrappers for all ButterFence Cloud backend endpoints.
 * All authenticated calls attach the Supabase access token as Bearer.
 */

import type {
    CloudFinding,
    ScanAllResult,
    GraphData,
    OrgPolicy,
    LLMProvider,
    CodeFixRequest,
    CodeFixResponse,
    RepoScanResponse,
} from './types'

// ─── Base fetch helper ─────────────────────────────────────────────────────────

async function apiFetch<T>(
    path: string,
    options: RequestInit = {},
    token?: string | null
): Promise<T> {
    const headers: Record<string, string> = {
        ...(options.headers as Record<string, string>),
    }

    if (token) {
        headers['Authorization'] = `Bearer ${token}`
    }

    // Don't set Content-Type for FormData — browser sets it with boundary
    if (!(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json'
    }

    const res = await fetch(path, { ...options, headers })

    if (!res.ok) {
        const text = await res.text().catch(() => res.statusText)
        throw new Error(`${res.status}: ${text}`)
    }

    return res.json() as Promise<T>
}

// ─── Auth-required wrapper ─────────────────────────────────────────────────────

function authFetch<T>(
    path: string,
    options: RequestInit,
    token: string | null
): Promise<T> {
    if (!token) throw new Error('Not authenticated')
    return apiFetch<T>(path, options, token)
}

// ─── Scan endpoints ────────────────────────────────────────────────────────────

export async function scanAll(
    token: string | null,
    codeFile?: File,
    iacFile?: File,
    runIam = true
): Promise<ScanAllResult> {
    const form = new FormData()
    if (codeFile) form.append('code_file', codeFile)
    if (iacFile) form.append('iac_file', iacFile)
    form.append('run_iam', String(runIam))

    return authFetch<ScanAllResult>(
        '/api/scan/all',
        { method: 'POST', body: form },
        token
    )
}

export async function scanIac(
    token: string | null,
    file: File
): Promise<{ findings: CloudFinding[] }> {
    const form = new FormData()
    form.append('file', file)

    return authFetch<{ findings: CloudFinding[] }>(
        '/api/iac/scan',
        { method: 'POST', body: form },
        token
    )
}

export async function reviewIam(
    token: string | null,
    mock = false
): Promise<{ findings: CloudFinding[] }> {
    return authFetch<{ findings: CloudFinding[] }>(
        `/api/iam/review${mock ? '?mock=true' : ''}`,
        { method: 'GET' },
        token
    )
}

export async function getFindings(
    token: string | null,
    params?: { type?: string; severity?: string; limit?: number }
): Promise<{ findings: CloudFinding[]; total: number }> {
    const q = new URLSearchParams()
    if (params?.type) q.set('type', params.type)
    if (params?.severity) q.set('severity', params.severity)
    if (params?.limit) q.set('limit', String(params.limit))

    return authFetch<{ findings: CloudFinding[]; total: number }>(
        `/api/cloud/findings${q.size ? '?' + q.toString() : ''}`,
        { method: 'GET' },
        token
    )
}

// ─── Settings endpoints ───────────────────────────────────────────────────────

export async function setLlmProvider(
    token: string | null,
    provider: LLMProvider
): Promise<{ provider: LLMProvider; status: string }> {
    return authFetch<{ provider: LLMProvider; status: string }>(
        '/api/settings/llm-provider',
        { method: 'POST', body: JSON.stringify({ provider }) },
        token
    )
}

// ─── Org policy endpoint ──────────────────────────────────────────────────────

export async function uploadOrgPolicy(
    token: string | null,
    policy: OrgPolicy | File
): Promise<{ status: string; org_name?: string }> {
    if (policy instanceof File) {
        const form = new FormData()
        form.append('file', policy)
        return authFetch<{ status: string; org_name?: string }>(
            '/api/org/config',
            { method: 'POST', body: form },
            token
        )
    }
    return authFetch<{ status: string; org_name?: string }>(
        '/api/org/config',
        { method: 'POST', body: JSON.stringify(policy) },
        token
    )
}

// ─── Graph endpoints ──────────────────────────────────────────────────────────

export async function getGraphData(
    token: string | null
): Promise<GraphData> {
    return authFetch<GraphData>('/api/graph/data', { method: 'GET' }, token)
}

export async function buildGraph(
    token: string | null,
    codeFile?: File,
    iacFile?: File
): Promise<{ status: string; node_count: number; edge_count: number }> {
    const form = new FormData()
    if (codeFile) form.append('code_file', codeFile)
    if (iacFile) form.append('iac_file', iacFile)
    return authFetch('/api/graph/build', { method: 'POST', body: form }, token)
}

export async function getBlastRadius(
    token: string | null,
    nodeId: string
): Promise<{ red: string[]; orange: string[]; green: string[] }> {
    return authFetch(
        '/api/graph/blast-radius',
        { method: 'POST', body: JSON.stringify({ node_id: nodeId }) },
        token
    )
}

export async function simulateAttack(
    token: string | null,
    nodeId: string
): Promise<{ path: string[]; narrative: string }> {
    return authFetch(
        '/api/graph/simulate',
        { method: 'POST', body: JSON.stringify({ node_id: nodeId }) },
        token
    )
}

// ─── Redteam / verify endpoint (existing, uses API key) ──────────────────────

export async function startVerify(
    apiKey: string,
    count = 10
): Promise<{ session_id: string }> {
    return apiFetch<{ session_id: string }>(
        '/redteam/start',
        {
            method: 'POST',
            body: JSON.stringify({ verify: true, count }),
            headers: { 'X-API-Key': apiKey },
        }
    )
}

// ─── Code Fix ─────────────────────────────────────────────────────────────────

/**
 * POST /api/code/fix
 * Sends a file + its findings to the backend. The LLM returns suggested edits.
 * This is a DRY RUN — no files are modified on the server.
 */
export async function suggestCodeFix(
    payload: CodeFixRequest,
    token: string,
): Promise<CodeFixResponse> {
    return apiFetch<CodeFixResponse>(
        '/api/code/fix',
        { method: 'POST', body: JSON.stringify(payload) },
        token,
    )
}

// ─── Full Repo Scan ───────────────────────────────────────────────────────────

/**
 * POST /api/scan/repo
 * Scan an entire local repo directory for code, IaC, and IAM issues in parallel.
 */
export async function scanRepo(
    repoPath: string,
    options: { include_iac?: boolean; include_code?: boolean; include_iam?: boolean } = {},
    token: string,
): Promise<RepoScanResponse> {
    return apiFetch<RepoScanResponse>(
        '/api/scan/repo',
        {
            method: 'POST',
            body: JSON.stringify({
                repo_path: repoPath,
                include_iac:  options.include_iac  ?? true,
                include_code: options.include_code ?? true,
                include_iam:  options.include_iam  ?? true,
            }),
        },
        token,
    )
}
