import { useState, useEffect } from 'react'
import {
  FileText,
  Download,
  CheckCircle2,
  Loader2,
  FileJson,
  FileCode,
  FileBadge,
  FileBarChart,
  Shield,
  Clock,
  RefreshCw,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { getFindings } from '../api'
import type { CloudFinding } from '../types'

// ── Export format definitions ──────────────────────────────────────────────────

interface ExportFormat {
  id: string
  label: string
  description: string
  ext: string
  mime: string
  icon: React.FC<{ size?: number; color?: string; strokeWidth?: number }>
  iconBg: string
  iconColor: string
  generate: (findings: CloudFinding[]) => string
}

function buildFormats(): ExportFormat[] {
  return [
    {
      id: 'json',
      label: 'JSON',
      description: 'Raw findings in structured JSON format, suitable for automation and integrations.',
      ext: 'json',
      mime: 'application/json',
      icon: FileJson,
      iconBg: 'rgba(0,201,122,0.10)',
      iconColor: 'var(--bf-green)',
      generate: (findings) => JSON.stringify({
        generated: new Date().toISOString(),
        tool: 'ButterFence Cloud',
        version: '1.0.0',
        total: findings.length,
        findings: findings.map(f => ({
          id: f.id ?? null,
          type: f.type,
          severity: f.severity,
          cvss: f.cvss,
          title: f.title,
          resource: f.resource,
          detail: f.detail,
          fix: f.fix,
          file: f.file,
          line: f.line,
        })),
      }, null, 2),
    },
    {
      id: 'sarif',
      label: 'SARIF 2.1',
      description: 'Static Analysis Results Interchange Format — compatible with GitHub Advanced Security.',
      ext: 'sarif',
      mime: 'application/json',
      icon: FileCode,
      iconBg: 'rgba(249,115,22,0.10)',
      iconColor: 'var(--sev-high)',
      generate: (findings) => JSON.stringify({
        version: '2.1.0',
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        runs: [{
          tool: { driver: { name: 'ButterFence Cloud', version: '1.0.0', rules: [] } },
          results: findings.map((f, i) => ({
            ruleId: `BF${String(i + 1).padStart(3, '0')}`,
            level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
            message: { text: `${f.title}: ${f.detail || f.fix}` },
            locations: [{ physicalLocation: { artifactLocation: { uri: f.file || f.resource } } }],
          })),
        }],
      }, null, 2),
    },
    {
      id: 'junit',
      label: 'JUnit XML',
      description: 'JUnit-compatible XML report for CI/CD integration (Jenkins, GitHub Actions).',
      ext: 'xml',
      mime: 'application/xml',
      icon: FileBarChart,
      iconBg: 'rgba(234,179,8,0.10)',
      iconColor: 'var(--sev-medium)',
      generate: (findings) => {
        const failures = findings.filter(f => f.severity === 'CRITICAL' || f.severity === 'HIGH').length
        const errors = findings.filter(f => f.severity === 'MEDIUM').length
        const cases = findings.map(f =>
          `  <testcase classname="${f.type || 'scan'}" name="${f.title} - ${f.resource}">\n` +
          `    <${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'failure' : 'error'} type="${f.severity}" message="CVSS ${f.cvss}: ${f.title}">Fix: ${f.fix}</${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'failure' : 'error'}>\n` +
          `  </testcase>`
        ).join('\n')
        return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="ButterFence Cloud" tests="${findings.length}" failures="${failures}" errors="${errors}" time="0">\n${cases}\n</testsuite>`
      },
    },
    {
      id: 'html',
      label: 'HTML Report',
      description: 'Human-readable HTML report with colour-coded severity badges.',
      ext: 'html',
      mime: 'text/html',
      icon: FileText,
      iconBg: 'rgba(99,102,241,0.10)',
      iconColor: '#818cf8',
      generate: (findings) => {
        const rows = findings.map(f =>
          `<tr><td class="${f.severity.toLowerCase()}">${f.severity}</td><td>${f.cvss}</td><td>${f.resource}</td><td>${f.title}</td><td>${f.fix}</td></tr>`
        ).join('\n')
        const crit = findings.filter(f => f.severity === 'CRITICAL').length
        const high = findings.filter(f => f.severity === 'HIGH').length
        const med = findings.filter(f => f.severity === 'MEDIUM').length
        const low = findings.filter(f => f.severity === 'LOW').length
        return `<!DOCTYPE html>
<html><head><title>ButterFence Cloud Report</title>
<style>body{font-family:Inter,sans-serif;background:#111714;color:#d8e8dc;padding:32px}
h1{color:#00c97a}.critical{color:#ef4444}.high{color:#f97316}.medium{color:#eab308}.low{color:#22c55e}
table{width:100%;border-collapse:collapse}td,th{padding:10px;border:1px solid #232c27}
th{background:#1a1f1c;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.summary{display:flex;gap:24px;margin:16px 0}.stat{font-size:24px;font-weight:700}</style>
</head><body>
<h1>🛡 ButterFence Cloud — Security Report</h1>
<p>Generated: ${new Date().toISOString()}</p>
<div class="summary">
<div><span class="stat critical">${crit}</span> Critical</div>
<div><span class="stat high">${high}</span> High</div>
<div><span class="stat medium">${med}</span> Medium</div>
<div><span class="stat low">${low}</span> Low</div>
</div>
<table><thead><tr><th>Severity</th><th>CVSS</th><th>Resource</th><th>Finding</th><th>Fix</th></tr></thead>
<tbody>
${rows}
</tbody></table></body></html>`
      },
    },
    {
      id: 'pdf',
      label: 'PDF (Text)',
      description: 'Print-ready text report for compliance and audit submission.',
      ext: 'txt',
      mime: 'text/plain',
      icon: FileText,
      iconBg: 'rgba(239,68,68,0.10)',
      iconColor: 'var(--sev-critical)',
      generate: (findings) => {
        const crit = findings.filter(f => f.severity === 'CRITICAL').length
        const high = findings.filter(f => f.severity === 'HIGH').length
        const med = findings.filter(f => f.severity === 'MEDIUM').length
        const low = findings.filter(f => f.severity === 'LOW').length
        const lines = findings.map(f =>
          `[${f.severity} | CVSS ${f.cvss}] ${f.title}\n  Resource: ${f.resource}\n  Fix: ${f.fix}`
        ).join('\n\n')
        return `BUTTERFENCE CLOUD — SECURITY SCAN REPORT
Generated: ${new Date().toLocaleString()}
==========================================

EXECUTIVE SUMMARY
-----------------
Total findings: ${findings.length}
  CRITICAL: ${crit}  HIGH: ${high}  MEDIUM: ${med}  LOW: ${low}

FINDINGS
--------
${lines || '(no findings)'}

==========================================
ButterFence Cloud v1.0.0`
      },
    },
    {
      id: 'badge',
      label: 'SVG Badge',
      description: 'Embeddable security score badge for your README or status page.',
      ext: 'svg',
      mime: 'image/svg+xml',
      icon: FileBadge,
      iconBg: 'rgba(0,201,122,0.10)',
      iconColor: 'var(--bf-green)',
      generate: (findings) => {
        const count = findings.length
        const hasCritical = findings.some(f => f.severity === 'CRITICAL')
        const color = count === 0 ? '#4c1' : hasCritical ? '#e05d44' : '#fe7d37'
        return `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="20">
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
  <stop offset="1" stop-opacity=".1"/></linearGradient>
  <rect rx="3" width="180" height="20" fill="#555"/>
  <rect rx="3" x="110" width="70" height="20" fill="${color}"/>
  <rect rx="3" width="180" height="20" fill="url(#s)"/>
  <g fill="#fff" font-family="Inter,sans-serif" font-size="11">
    <text x="6" y="15">ButterFence</text>
    <text x="116" y="15" fill="#fff">${count} finding${count !== 1 ? 's' : ''}</text>
  </g>
</svg>`
      },
    },
  ]
}

// ── Main component ─────────────────────────────────────────────────────────────

export default function ReportPage() {
  const { accessToken } = useAuth()
  const [findings, setFindings] = useState<CloudFinding[]>([])
  const [isLoading, setIsLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [downloadedIds, setDownloadedIds] = useState<Set<string>>(new Set())

  const EXPORT_FORMATS = buildFormats()

  // Fetch real findings on mount and when token changes
  useEffect(() => {
    if (!accessToken) return
    setIsLoading(true)
    setLoadError(null)
    getFindings(accessToken, { limit: 500 })
      .then(res => setFindings(res.findings))
      .catch(err => setLoadError(err instanceof Error ? err.message : 'Failed to load findings'))
      .finally(() => setIsLoading(false))
  }, [accessToken])

  const handleRefresh = () => {
    if (!accessToken) return
    setIsLoading(true)
    setLoadError(null)
    getFindings(accessToken, { limit: 500 })
      .then(res => setFindings(res.findings))
      .catch(err => setLoadError(err instanceof Error ? err.message : 'Failed to load findings'))
      .finally(() => setIsLoading(false))
  }

  const handleDownload = async (fmt: ExportFormat) => {
    if (downloadingId) return
    setDownloadingId(fmt.id)

    await new Promise(r => setTimeout(r, 400))

    const content = fmt.generate(findings)
    const blob = new Blob([content], { type: fmt.mime })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `butterfence-report-${Date.now()}.${fmt.ext}`
    a.click()
    URL.revokeObjectURL(url)

    setDownloadingId(null)
    setDownloadedIds(prev => new Set([...prev, fmt.id]))

    // clear checkmark after 3s
    setTimeout(() => {
      setDownloadedIds(prev => {
        const next = new Set(prev)
        next.delete(fmt.id)
        return next
      })
    }, 3000)
  }

  const lastGenerated = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

  return (
    <div className="bf-panel">

      {/* ── Header ── */}
      <div className="bf-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Shield size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 className="bf-panel-title">Export Reports</h1>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--text-muted)', fontSize: '12.5px' }}>
          <button
            id="report-refresh-btn"
            onClick={handleRefresh}
            disabled={isLoading}
            style={{
              background: 'transparent',
              border: '1px solid var(--border)',
              borderRadius: 'var(--radius-sm)',
              padding: '5px 10px',
              color: 'var(--text-muted)',
              cursor: isLoading ? 'not-allowed' : 'pointer',
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              fontSize: '12px',
              fontFamily: 'var(--font-ui)',
            }}
          >
            <RefreshCw size={12} style={isLoading ? { animation: 'spin 0.7s linear infinite' } : undefined} />
            Refresh
          </button>
          <Clock size={13} />
          <span>Last loaded: {lastGenerated}</span>
          <span style={{ marginLeft: '8px', padding: '3px 10px', borderRadius: '999px', background: findings.length > 0 ? 'var(--bf-green-dim)' : 'rgba(100,100,100,0.15)', color: findings.length > 0 ? 'var(--bf-green)' : 'var(--text-muted)', fontWeight: 600, fontSize: '12px', border: `1px solid ${findings.length > 0 ? 'var(--bf-green-border)' : 'var(--border)'}` }}>
            {isLoading ? '…' : `${findings.length} finding${findings.length !== 1 ? 's' : ''}`}
          </span>
        </div>
      </div>

      {/* ── Error banner ── */}
      {loadError && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: '8px',
          padding: '10px 24px', background: 'rgba(239,68,68,0.08)',
          borderBottom: '1px solid rgba(239,68,68,0.15)',
          color: '#ef4444', fontSize: '13px', flexShrink: 0,
        }}>
          {loadError}
        </div>
      )}

      {/* ── Body: card grid ── */}
      <div className="bf-panel-body" style={{ padding: '24px' }}>
        <div className="bf-export-grid">
          {EXPORT_FORMATS.map(fmt => {
            const Icon = fmt.icon
            const isLoadingFmt = downloadingId === fmt.id
            const isDone = downloadedIds.has(fmt.id)

            return (
              <div key={fmt.id} className="bf-export-card">
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: '14px' }}>
                  <div
                    className="bf-export-icon-wrap"
                    style={{ background: fmt.iconBg }}
                  >
                    <Icon size={18} color={fmt.iconColor} strokeWidth={1.8} />
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <p className="bf-export-label">{fmt.label}</p>
                    <p className="bf-export-desc">{fmt.description}</p>
                  </div>
                </div>

                <button
                  id={`export-btn-${fmt.id}`}
                  className="bf-export-btn"
                  onClick={() => handleDownload(fmt)}
                  disabled={!!downloadingId || isLoading}
                  style={{
                    background: isDone
                      ? 'rgba(0,201,122,0.10)'
                      : 'var(--bf-green)',
                    color: isDone ? 'var(--bf-green)' : '#000',
                    border: isDone ? '1px solid var(--bf-green-border)' : 'none',
                    borderRadius: 'var(--radius-sm)',
                    padding: '9px 0',
                    width: '100%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '7px',
                    fontSize: '13px',
                    fontWeight: 600,
                    fontFamily: 'var(--font-ui)',
                    cursor: downloadingId || isLoading ? 'not-allowed' : 'pointer',
                    transition: 'background 0.15s ease, color 0.15s ease',
                    opacity: (downloadingId && !isLoadingFmt) || isLoading ? 0.5 : 1,
                  }}
                >
                  {isLoadingFmt && (
                    <Loader2 size={14} style={{ animation: 'spin 0.7s linear infinite' }} />
                  )}
                  {isDone && <CheckCircle2 size={14} style={{ animation: 'successPop 0.3s ease' }} />}
                  {!isLoadingFmt && !isDone && <Download size={14} />}
                  {isLoadingFmt ? 'Generating…' : isDone ? 'Downloaded!' : 'Download'}
                </button>
              </div>
            )
          })}
        </div>

        {/* ── Empty state ── */}
        {!isLoading && findings.length === 0 && !loadError && (
          <div style={{
            marginTop: '24px',
            padding: '20px',
            textAlign: 'center',
            color: 'var(--text-muted)',
            fontSize: '13px',
            border: '1px dashed var(--border)',
            borderRadius: '10px',
          }}>
            No findings yet. Run a scan first (IaC Scan, IAM Review, or Code Scan) to generate exportable reports.
          </div>
        )}

        {/* ── Info box ── */}
        <div style={{
          marginTop: '24px',
          padding: '16px 20px',
          background: 'var(--bg-info-box)',
          border: '1px solid var(--bf-green-border)',
          borderRadius: '10px',
          fontSize: '12.5px',
          color: 'var(--text-muted)',
          lineHeight: 1.6,
        }}>
          <span style={{ color: 'var(--bf-green)', fontWeight: 600 }}>ℹ SARIF 2.1</span>
          {' '}is compatible with GitHub Advanced Security, GitLab SAST, and VS Code Security extensions.
          Upload the <code style={{ fontFamily: 'var(--font-mono)', fontSize: '12px', background: 'rgba(0,201,122,0.08)', padding: '1px 5px', borderRadius: '4px' }}>.sarif</code> file
          {' '}to your repository's Security tab to surface findings in pull requests automatically.
        </div>
      </div>

    </div>
  )
}
