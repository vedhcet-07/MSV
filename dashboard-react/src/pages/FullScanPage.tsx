/**
 * FullScanPage — Phase 5
 *
 * Scans an entire local repository (code + IaC + IAM) via POST /api/scan/repo.
 * Shows summary cards by severity and category, then a full findings table
 * for each scan type with "Suggest Fix" buttons wired to CodeFixModal.
 */

import { useState, useRef, useEffect } from 'react'
import { useAuth } from '../context/AuthContext'
import { scanRepo, suggestCodeFix } from '../api'
import type { RepoScanResponse, CloudFinding, CodeFixResponse } from '../types'
import FindingsTable from '../components/shared/FindingsTable'
import SeverityBadge from '../components/shared/SeverityBadge'
import CodeFixModal from '../components/shared/CodeFixModal'

// ── Toggle which scan types to include ────────────────────────────────────────

interface ScanOptions {
  include_code: boolean
  include_iac: boolean
  include_iam: boolean
}

// ── SPA global state cache to survive tab switches ───────────────────────────
let _cachedRepoPath = ''
let _cachedOptions: ScanOptions = { include_code: true, include_iac: true, include_iam: true }
let _cachedResult: RepoScanResponse | null = null
let _cachedActiveTab: 'code' | 'iac' | 'iam' = 'code'

// ── Component ─────────────────────────────────────────────────────────────────

export default function FullScanPage() {
  const { session } = useAuth()
  const token = session?.access_token ?? ''

  const [repoPath, setRepoPath] = useState(_cachedRepoPath)
  const [options, setOptions] = useState<ScanOptions>(_cachedOptions)
  const [scanning, setScanning] = useState(false)
  const [result, setResult] = useState<RepoScanResponse | null>(_cachedResult)
  const [scanError, setScanError] = useState<string | null>(null)
  const [activeTab, setActiveTab] = useState<'code' | 'iac' | 'iam'>(_cachedActiveTab)

  useEffect(() => {
    _cachedRepoPath = repoPath
    _cachedOptions = options
    _cachedResult = result
    _cachedActiveTab = activeTab
  }, [repoPath, options, result, activeTab])

  // Code Fix modal state
  const [fixLoading, setFixLoading] = useState(false)
  const [fixError, setFixError] = useState<string | null>(null)
  const [fixResponse, setFixResponse] = useState<CodeFixResponse | null>(null)
  const [fixFilePath, setFixFilePath] = useState('')
  const [showFixModal, setShowFixModal] = useState(false)

  // File content cache (only from code scan findings)
  const fileCache = useRef<Map<string, string>>(new Map())

  // ── Handlers ────────────────────────────────────────────────────────────────

  const handleScan = async () => {
    if (!repoPath.trim()) return
    setScanError(null)
    setResult(null)
    setScanning(true)
    fileCache.current.clear()
    try {
      const res = await scanRepo(repoPath.trim(), options, token)
      setResult(res)
      setActiveTab(options.include_code ? 'code' : options.include_iac ? 'iac' : 'iam')
    } catch (e: unknown) {
      setScanError(e instanceof Error ? e.message : 'Scan failed.')
    } finally {
      setScanning(false)
    }
  }

  const handleSuggestFix = async (finding: CloudFinding) => {
    if (!finding.file) {
      setFixError('No file path attached to this finding.')
      setFixFilePath('')
      setFixResponse(null)
      setShowFixModal(true)
      return
    }

    setFixFilePath(finding.file)
    setFixError(null)
    setFixResponse(null)
    setFixLoading(true)
    setShowFixModal(true)

    // Fetch file content — use cache to avoid repeated round-trips
    let content = fileCache.current.get(finding.file) ?? ''
    if (!content) {
      try {
        const resp = await fetch(`/api/file?path=${encodeURIComponent(finding.file)}`, {
          headers: { Authorization: `Bearer ${token}` },
        })
        if (resp.ok) {
          content = await resp.text()
          fileCache.current.set(finding.file, content)
        }
      } catch { /* leave empty */ }
    }

    try {
      const fix = await suggestCodeFix(
        {
          file_path: finding.file,
          file_content: content,
          findings: [{
            rule_id: finding.type,
            message: finding.title,
            severity: finding.severity,
            start_line: finding.line ?? 0,
            end_line: finding.line ?? 0,
            detail: finding.detail,
          }],
        },
        token,
      )
      setFixResponse(fix)
    } catch (e: unknown) {
      setFixError(e instanceof Error ? e.message : 'Fix generation failed.')
    } finally {
      setFixLoading(false)
    }
  }

  // ── Findings table columns ───────────────────────────────────────────────────

  const commonColumns = (onFix: (f: CloudFinding) => void) => [
    {
      key: 'severity' as keyof CloudFinding,
      label: 'Severity',
      render: (_: CloudFinding[keyof CloudFinding], row: CloudFinding) => (
        <SeverityBadge severity={row.severity} />
      ),
    },
    { key: 'title' as keyof CloudFinding, label: 'Issue' },
    { key: 'resource' as keyof CloudFinding, label: 'Resource', type: 'mono' as const },
    { key: 'file' as keyof CloudFinding, label: 'File', type: 'mono' as const },
    {
      key: 'title' as keyof CloudFinding,
      label: 'Fix',
      render: (_: CloudFinding[keyof CloudFinding], row: CloudFinding) => (
        <button
          style={btnStyle}
          onClick={() => onFix(row)}
          title="Ask AI to suggest a fix"
        >
          ✦ Suggest Fix
        </button>
      ),
    },
  ]

  const activeFindings: CloudFinding[] =
    activeTab === 'code' ? (result?.code_findings ?? [])
      : activeTab === 'iac' ? (result?.iac_findings ?? [])
        : (result?.iam_findings ?? [])

  // ── Render ──────────────────────────────────────────────────────────────────

  return (
    <div style={styles.page}>
      {/* Modal */}
      {showFixModal && (
        <CodeFixModal
          filePath={fixFilePath}
          response={fixResponse}
          loading={fixLoading}
          error={fixError}
          onClose={() => setShowFixModal(false)}
        />
      )}

      {/* Page header */}
      <div style={styles.pageHeader}>
        <h1 style={styles.h1}>Full Repo Scan</h1>
        {result && (
          <span style={styles.scanIdBadge}>scan&nbsp;#{result.scan_id}</span>
        )}
      </div>

      {/* Input row */}
      <div style={styles.inputRow}>
        <input
          id="full-scan-path-input"
          style={styles.pathInput}
          type="text"
          placeholder="Absolute path to repo (e.g. C:\Users\HP\ButterFence-AWS)"
          value={repoPath}
          onChange={e => setRepoPath(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter') handleScan() }}
        />
        <div style={styles.toggleRow}>
          {(['include_code', 'include_iac', 'include_iam'] as (keyof ScanOptions)[]).map(k => (
            <label key={k} style={styles.toggle}>
              <input
                type="checkbox"
                checked={options[k]}
                onChange={e => setOptions(o => ({ ...o, [k]: e.target.checked }))}
                style={{ accentColor: 'var(--bf-green)' }}
              />
              {k.replace('include_', '').toUpperCase()}
            </label>
          ))}
        </div>
        <button
          id="full-scan-run-btn"
          style={{ ...styles.scanBtn, opacity: scanning || !repoPath.trim() ? 0.6 : 1 }}
          onClick={handleScan}
          disabled={scanning || !repoPath.trim()}
        >
          {scanning ? '⟳ Scanning…' : '⚡ Scan Repo'}
        </button>
      </div>

      {/* Error */}
      {scanError && <div style={styles.errBox}>{scanError}</div>}

      {/* Empty / loading hint */}
      {!result && !scanning && !scanError && (
        <div style={styles.emptyState}>
          <div style={{ fontSize: '40px' }}>🔍</div>
          <p style={styles.emptyText}>Enter a repository path and click <strong>Scan Repo</strong> to begin.</p>
        </div>
      )}

      {scanning && (
        <div style={styles.emptyState}>
          <div style={styles.bigSpinner} />
          <p style={styles.emptyText}>Scanning code, IaC, and IAM in parallel…</p>
        </div>
      )}

      {/* Summary cards */}
      {result && (
        <>
          <div style={styles.summaryGrid}>
            {[
              { label: 'Critical', value: result.summary.critical, color: '#ff4d4d' },
              { label: 'High', value: result.summary.high, color: '#ff9800' },
              { label: 'Medium', value: result.summary.medium, color: '#f5c518' },
              { label: 'Low', value: result.summary.low, color: '#4a9eff' },
              { label: 'Code', value: result.summary.code_count, color: 'var(--text-muted)' },
              { label: 'IaC', value: result.summary.iac_count, color: 'var(--text-muted)' },
              { label: 'IAM', value: result.summary.iam_count, color: 'var(--text-muted)' },
              { label: 'Total', value: result.summary.total, color: 'var(--bf-green)' },
            ].map(({ label, value, color }) => (
              <div key={label} style={styles.card}>
                <div style={{ ...styles.cardValue, color }}>{value}</div>
                <div style={styles.cardLabel}>{label}</div>
              </div>
            ))}
          </div>

          {/* Tabs */}
          <div style={styles.tabs}>
            {(['code', 'iac', 'iam'] as const).map(tab => (
              <button
                key={tab}
                id={`full-scan-tab-${tab}`}
                style={{ ...styles.tab, ...(activeTab === tab ? styles.tabActive : {}) }}
                onClick={() => setActiveTab(tab)}
              >
                {tab === 'code' ? `Code (${result.code_findings.length})`
                  : tab === 'iac' ? `IaC (${result.iac_findings.length})`
                    : `IAM (${result.iam_findings.length})`}
              </button>
            ))}
          </div>

          {/* Findings table */}
          <div style={styles.tableWrap}>
            <FindingsTable
              columns={commonColumns(handleSuggestFix)}
              rows={activeFindings}
              emptyMessage={`No ${activeTab.toUpperCase()} findings. ✓`}
            />
          </div>

          <div style={styles.elapsed}>
            Completed in {(result.elapsed_ms / 1000).toFixed(2)}s
          </div>
        </>
      )}
    </div>
  )
}

// ── Styles ────────────────────────────────────────────────────────────────────

const btnStyle: React.CSSProperties = {
  background: 'var(--bf-green-dim)',
  border: '1px solid var(--bf-green-border)',
  color: 'var(--bf-green)',
  borderRadius: '6px',
  padding: '4px 10px',
  fontSize: '11.5px',
  fontWeight: 600,
  cursor: 'pointer',
  fontFamily: 'var(--font-ui)',
  whiteSpace: 'nowrap',
  transition: 'all 0.12s',
}

const styles: Record<string, React.CSSProperties> = {
  page: { padding: '28px 32px', display: 'flex', flexDirection: 'column', gap: '20px', height: '100%', overflowY: 'auto' },
  pageHeader: { display: 'flex', alignItems: 'center', gap: '12px' },
  h1: { margin: 0, fontSize: '20px', fontWeight: 700, color: 'var(--text-primary)', fontFamily: 'var(--font-ui)' },
  scanIdBadge: {
    fontSize: '11px', background: 'var(--bf-green-dim)', border: '1px solid var(--bf-green-border)',
    color: 'var(--bf-green)', borderRadius: '6px', padding: '3px 10px', fontFamily: 'var(--font-mono)',
  },
  inputRow: { display: 'flex', gap: '10px', alignItems: 'center', flexWrap: 'wrap' },
  pathInput: {
    flex: 1, minWidth: '260px',
    background: 'var(--bg-input)', border: '1px solid var(--border)',
    borderRadius: '8px', padding: '9px 14px',
    color: 'var(--text-primary)', fontSize: '13px', fontFamily: 'var(--font-mono)',
    outline: 'none',
  },
  toggleRow: { display: 'flex', gap: '14px', alignItems: 'center' },
  toggle: { display: 'flex', alignItems: 'center', gap: '5px', fontSize: '12px', color: 'var(--text-muted)', cursor: 'pointer', userSelect: 'none', fontFamily: 'var(--font-ui)' },
  scanBtn: {
    background: 'var(--bf-green)', color: '#000', border: 'none', borderRadius: '8px',
    padding: '9px 22px', fontSize: '13px', fontWeight: 700, cursor: 'pointer', fontFamily: 'var(--font-ui)',
    whiteSpace: 'nowrap', transition: 'opacity 0.15s',
  },
  errBox: {
    background: 'rgba(255,60,60,0.08)', border: '1px solid rgba(255,60,60,0.25)',
    borderRadius: '10px', padding: '14px 18px', fontSize: '13px', color: '#ff6b6b',
  },
  emptyState: { flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '14px', padding: '60px 0' },
  emptyText: { color: 'var(--text-muted)', fontSize: '13.5px', textAlign: 'center', maxWidth: '380px', lineHeight: 1.6, fontFamily: 'var(--font-ui)' },
  bigSpinner: {
    width: '42px', height: '42px',
    border: '3px solid var(--border)', borderTopColor: 'var(--bf-green)',
    borderRadius: '50%', animation: 'spin 0.8s linear infinite',
  },
  summaryGrid: { display: 'grid', gridTemplateColumns: 'repeat(8, 1fr)', gap: '10px' },
  card: {
    background: 'var(--bg-surface)', border: '1px solid var(--border)',
    borderRadius: '10px', padding: '14px 10px', textAlign: 'center',
  },
  cardValue: { fontSize: '24px', fontWeight: 700, fontFamily: 'var(--font-ui)' },
  cardLabel: { fontSize: '10.5px', color: 'var(--text-muted)', marginTop: '4px', fontFamily: 'var(--font-ui)', textTransform: 'uppercase', letterSpacing: '0.06em' },
  tabs: { display: 'flex', gap: '6px', borderBottom: '1px solid var(--border)', paddingBottom: '0' },
  tab: {
    background: 'transparent', border: 'none', cursor: 'pointer',
    color: 'var(--text-muted)', fontSize: '13px', fontFamily: 'var(--font-ui)',
    padding: '8px 16px', borderRadius: '8px 8px 0 0', transition: 'all 0.12s',
  },
  tabActive: {
    background: 'var(--sidebar-active-bg)',
    color: 'var(--bf-green)', fontWeight: 600,
    borderBottom: '2px solid var(--bf-green)',
  },
  tableWrap: { flex: 1, border: '1px solid var(--border)', borderRadius: '10px', overflow: 'hidden', minHeight: '200px' },
  elapsed: { fontSize: '11px', color: 'var(--text-muted)', textAlign: 'right', fontFamily: 'var(--font-mono)' },
}
