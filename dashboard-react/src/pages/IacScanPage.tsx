import { useState, useEffect } from 'react'
import {
  Server,
  Upload,
  Link2,
  XCircle,
  FileText,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { scanIac } from '../api'
import type { CloudFinding } from '../types'
import ScanButton from '../components/shared/ScanButton'
import EmptyState from '../components/shared/EmptyState'
import FindingsTable from '../components/shared/FindingsTable'
import type { TableColumn } from '../components/shared/FindingsTable'
import FileUpload from '../components/shared/FileUpload'
import { getSeverityRank } from '../utils/severity'

// ── Column definitions ─────────────────────────────────────────────────────────

const COLUMNS: TableColumn<CloudFinding>[] = [
  { key: 'severity', label: 'Severity', type: 'severity' },
  { key: 'cvss', label: 'CVSS', type: 'cvss' },
  { key: 'file', label: 'File', type: 'mono' },
  { key: 'title', label: 'Misconfiguration', type: 'text' },
  { key: 'fix', label: 'Fix', type: 'fix' },
]

// ── Severity summary ───────────────────────────────────────────────────────────

function sevCount(findings: CloudFinding[], sev: string) {
  return findings.filter(f => f.severity === sev).length
}

// ── Input mode toggle ──────────────────────────────────────────────────────────

type InputMode = 'file' | 'url'

// ── SPA global state cache to survive tab switches ───────────────────────────
let _cachedInputMode: InputMode = 'file'
let _cachedRepoUrl = ''
let _cachedFindings: CloudFinding[] = []
let _cachedHasScanned = false

// ── Main component ─────────────────────────────────────────────────────────────

export default function IacScanPage() {
  const { accessToken } = useAuth()

  // input state
  const [inputMode, setInputMode] = useState<InputMode>(_cachedInputMode)
  const [iacFile, setIacFile] = useState<File | null>(null)
  const [repoUrl, setRepoUrl] = useState(_cachedRepoUrl)

  // scan state
  const [isScanning, setIsScanning] = useState(false)
  const [findings, setFindings] = useState<CloudFinding[]>(_cachedFindings)
  const [hasScanned, setHasScanned] = useState(_cachedHasScanned)
  const [scanError, setScanError] = useState<string | null>(null)


  useEffect(() => {
    _cachedInputMode = inputMode
    _cachedRepoUrl = repoUrl
    _cachedFindings = findings
    _cachedHasScanned = hasScanned
  }, [inputMode, repoUrl, findings, hasScanned])

  // ── handlers ──────────────────────────────────────────────────────────────

  const handleScan = async () => {
    setScanError(null)

    if (inputMode === 'file' && !iacFile) {
      setScanError('Please upload an IaC file (.tf, .yaml, .json).')
      return
    }
    if (inputMode === 'url' && !repoUrl.trim()) {
      setScanError('Please enter a GitHub repository URL.')
      return
    }

    setIsScanning(true)
    try {
      let result: { findings: CloudFinding[] }

      if (inputMode === 'file' && iacFile) {
        result = await scanIac(accessToken, iacFile)
      } else {
        // URL mode: create a mock text file from the URL for now (backend clones later)
        const blob = new Blob([`# IaC scan target: ${repoUrl}`], { type: 'text/plain' })
        const mockFile = new File([blob], 'repo-url.txt', { type: 'text/plain' })
        result = await scanIac(accessToken, mockFile)
      }

      const sorted = [...result.findings].sort(
        (a, b) => getSeverityRank(a.severity) - getSeverityRank(b.severity)
      )
      setFindings(sorted)
      setHasScanned(true)
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'IaC scan failed')
    } finally {
      setIsScanning(false)
    }
  }

  // ── summary counts ─────────────────────────────────────────────────────────

  const crit = sevCount(findings, 'CRITICAL')
  const high = sevCount(findings, 'HIGH')
  const med = sevCount(findings, 'MEDIUM')
  const low = sevCount(findings, 'LOW')

  // ── render ─────────────────────────────────────────────────────────────────

  return (
    <div className="bf-panel">

      {/* ── Header ── */}
      <div className="bf-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Server size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 className="bf-panel-title">IaC Scan</h1>
        </div>
        {hasScanned && (
          <div className="bf-findings-pill">
            <FileText size={13} />
            Findings&nbsp;<strong>{findings.length}</strong>
          </div>
        )}
      </div>

      {/* ── Input mode toggle ── */}
      <div style={{
        display: 'flex',
        gap: '6px',
        padding: '12px 24px 0',
        flexShrink: 0,
      }}>
        {(['file', 'url'] as InputMode[]).map(mode => (
          <button
            key={mode}
            id={`iac-mode-${mode}`}
            onClick={() => { setInputMode(mode); setScanError(null) }}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '5px',
              padding: '5px 14px',
              borderRadius: '999px',
              border: `1.5px solid ${inputMode === mode ? 'var(--bf-green)' : 'transparent'}`,
              background: inputMode === mode ? 'var(--bf-green-dim)' : 'transparent',
              color: inputMode === mode ? 'var(--bf-green)' : 'var(--text-muted)',
              fontSize: '12.5px',
              fontWeight: inputMode === mode ? 600 : 400,
              cursor: 'pointer',
              fontFamily: 'var(--font-ui)',
              transition: 'all 0.15s ease',
            }}
          >
            {mode === 'file'
              ? <><Upload size={12} /> Upload File</>
              : <><Link2 size={12} /> GitHub URL</>}
          </button>
        ))}
      </div>

      {/* ── Input row ── */}
      <div className="bf-input-row">
        {inputMode === 'file' ? (
          <FileUpload
            id="iac-file-input"
            accept=".tf,.yaml,.yml,.json,.hcl"
            label="Upload IaC file (.tf, .yaml, .yml, .json, .hcl)"
            file={iacFile}
            onChange={f => { setIacFile(f); setScanError(null) }}
            disabled={isScanning}
          />
        ) : (
          <input
            id="iac-url-input"
            className="bf-mono-input"
            type="url"
            placeholder="https://github.com/org/repo"
            value={repoUrl}
            onChange={e => { setRepoUrl(e.target.value); setScanError(null) }}
          />
        )}

        <ScanButton
          id="iac-scan-btn"
          isLoading={isScanning}
          onClick={handleScan}
          label="Scan"
        />
      </div>

      {/* ── Error banner ── */}
      {scanError && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: '8px',
          padding: '10px 24px',
          background: 'rgba(239,68,68,0.08)',
          borderBottom: '1px solid rgba(239,68,68,0.15)',
          color: '#ef4444', fontSize: '13px', flexShrink: 0,
        }}>
          <XCircle size={14} />
          {scanError}
        </div>
      )}

      {/* ── Body ── */}
      <div className="bf-panel-body">
        {!hasScanned && !isScanning && (
          <EmptyState
            icon={Server}
            message="Upload a Terraform / CloudFormation file or enter a GitHub URL and click Scan"
          />
        )}

        {isScanning && (
          <div className="bf-scanning-state">
            <div className="bf-spinner" style={{ width: 28, height: 28 }} />
            <p className="bf-scanning-state-text">Scanning infrastructure code…</p>
          </div>
        )}

        {hasScanned && !isScanning && (
          <FindingsTable<CloudFinding>
            columns={COLUMNS}
            rows={findings}
            emptyMessage="No IaC misconfigurations found. Infrastructure looks clean!"
          />
        )}
      </div>

      {/* ── Summary footer ── */}
      <div className="bf-summary-footer">
        {hasScanned ? (
          <>
            <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>
              {findings.length} misconfiguration{findings.length !== 1 ? 's' : ''}
            </span>
            <span style={{ color: 'var(--text-muted)', margin: '0 4px' }}>·</span>
            {crit > 0 && <span style={{ color: 'var(--sev-critical)', fontWeight: 600 }}>{crit} CRIT</span>}
            {high > 0 && <span style={{ color: 'var(--sev-high)', fontWeight: 600 }}>{high} HIGH</span>}
            {med > 0 && <span style={{ color: 'var(--sev-medium)', fontWeight: 600 }}>{med} MED</span>}
            {low > 0 && <span style={{ color: 'var(--sev-low)', fontWeight: 600 }}>{low} LOW</span>}
            {findings.length === 0 && <span style={{ color: 'var(--bf-green)' }}>All clear ✓</span>}
          </>
        ) : (
          <span>Run a scan to see IaC misconfigurations</span>
        )}
      </div>

    </div>
  )
}
