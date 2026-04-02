import { useState, useEffect } from 'react'
import {
  Users,
  XCircle,
  FileText,
  ToggleLeft,
  ToggleRight,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { reviewIam } from '../api'
import type { CloudFinding } from '../types'
import ScanButton from '../components/shared/ScanButton'
import EmptyState from '../components/shared/EmptyState'
import FindingsTable from '../components/shared/FindingsTable'
import type { TableColumn } from '../components/shared/FindingsTable'
import { getSeverityRank } from '../utils/severity'

// ── Column definitions ─────────────────────────────────────────────────────────

const COLUMNS: TableColumn<CloudFinding>[] = [
  { key: 'severity', label: 'Severity', type: 'severity' },
  { key: 'cvss', label: 'CVSS', type: 'cvss' },
  { key: 'resource', label: 'Principal', type: 'mono' },
  { key: 'title', label: 'Issue', type: 'text' },
  { key: 'fix', label: 'Recommendation', type: 'fix' },
]

// ── Severity summary ───────────────────────────────────────────────────────────

function sevCount(findings: CloudFinding[], sev: string) {
  return findings.filter(f => f.severity === sev).length
}

// ── SPA global state cache to survive tab switches ───────────────────────────
let _cachedMockMode = false
let _cachedArnValue = ''
let _cachedFindings: CloudFinding[] = []
let _cachedHasReviewed = false

// ── Main component ─────────────────────────────────────────────────────────────

export default function IamReviewPage() {
  const { accessToken } = useAuth()

  // input state
  const [mockMode, setMockMode] = useState(_cachedMockMode)
  const [arnValue, setArnValue] = useState(_cachedArnValue)

  // scan state
  const [isReviewing, setIsReviewing] = useState(false)
  const [findings, setFindings] = useState<CloudFinding[]>(_cachedFindings)
  const [hasReviewed, setHasReviewed] = useState(_cachedHasReviewed)
  const [scanError, setScanError] = useState<string | null>(null)

  useEffect(() => {
    _cachedMockMode = mockMode
    _cachedArnValue = arnValue
    _cachedFindings = findings
    _cachedHasReviewed = hasReviewed
  }, [mockMode, arnValue, findings, hasReviewed])

  // ── handler ───────────────────────────────────────────────────────────────

  const handleReview = async () => {
    setScanError(null)
    setIsReviewing(true)
    try {
      const result = await reviewIam(accessToken, mockMode)
      const sorted = [...result.findings].sort(
        (a, b) => getSeverityRank(a.severity) - getSeverityRank(b.severity)
      )
      setFindings(sorted)
      setHasReviewed(true)
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'IAM review failed')
    } finally {
      setIsReviewing(false)
    }
  }

  // ── summary counts ─────────────────────────────────────────────────────────

  const crit = sevCount(findings, 'CRITICAL')
  const high = sevCount(findings, 'HIGH')
  const med = sevCount(findings, 'MEDIUM')
  const low = sevCount(findings, 'LOW')

  // unique principals
  const principalCount = new Set(findings.map(f => f.resource)).size

  // ── render ─────────────────────────────────────────────────────────────────

  return (
    <div className="bf-panel">

      {/* ── Header ── */}
      <div className="bf-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Users size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 className="bf-panel-title">IAM Review</h1>
        </div>
        {hasReviewed && (
          <div className="bf-findings-pill">
            <FileText size={13} />
            Findings&nbsp;<strong>{findings.length}</strong>
          </div>
        )}
      </div>

      {/* ── Input row ── */}
      <div className="bf-input-row" style={{ alignItems: 'center' }}>
        {/* ARN input */}
        <input
          id="iam-arn-input"
          className="bf-mono-input"
          type="text"
          placeholder={mockMode ? 'Mock mode — no ARN required' : 'arn:aws:iam::123456789012:root'}
          value={arnValue}
          disabled={mockMode}
          onChange={e => { setArnValue(e.target.value); setScanError(null) }}
        />

        {/* Mock mode toggle */}
        <button
          id="iam-mock-toggle"
          type="button"
          onClick={() => setMockMode(prev => !prev)}
          title={mockMode ? 'Using mock data — click to use live AWS' : 'Using live AWS — click to use mock data'}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
            padding: '8px 14px',
            background: mockMode ? 'var(--bf-green-dim)' : 'transparent',
            border: `1.5px solid ${mockMode ? 'var(--bf-green-border)' : 'var(--border)'}`,
            borderRadius: 'var(--radius-sm)',
            color: mockMode ? 'var(--bf-green)' : 'var(--text-muted)',
            fontSize: '12.5px',
            fontWeight: 500,
            cursor: 'pointer',
            fontFamily: 'var(--font-ui)',
            transition: 'all 0.15s ease',
            flexShrink: 0,
            whiteSpace: 'nowrap',
          }}
        >
          {mockMode
            ? <ToggleRight size={15} style={{ flexShrink: 0 }} />
            : <ToggleLeft size={15} style={{ flexShrink: 0 }} />}
          Mock Mode
        </button>

        <ScanButton
          id="iam-review-btn"
          isLoading={isReviewing}
          onClick={handleReview}
          label="Review"
        />
      </div>

      {/* ── Mock mode info bar ── */}
      {mockMode && (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '8px',
          padding: '8px 24px',
          background: 'var(--bf-green-dim)',
          borderBottom: '1px solid var(--bf-green-border)',
          color: 'var(--bf-green)',
          fontSize: '12px',
          flexShrink: 0,
        }}>
          <ToggleRight size={13} />
          <span>
            <strong>Mock mode on</strong> — using simulated IAM data. Toggle off to connect live AWS credentials.
          </span>
        </div>
      )}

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
        {!hasReviewed && !isReviewing && (
          <EmptyState
            icon={Users}
            message={
              mockMode
                ? 'Click Review to run a simulated IAM analysis'
                : 'Enter an AWS Account ARN and click Review'
            }
          />
        )}

        {isReviewing && (
          <div className="bf-scanning-state">
            <div className="bf-spinner" style={{ width: 28, height: 28 }} />
            <p className="bf-scanning-state-text">Reviewing IAM permissions…</p>
          </div>
        )}

        {hasReviewed && !isReviewing && (
          <FindingsTable<CloudFinding>
            columns={COLUMNS}
            rows={findings}
            emptyMessage="No IAM issues found. Permissions look well-scoped!"
          />
        )}
      </div>

      {/* ── Summary footer ── */}
      <div className="bf-summary-footer">
        {hasReviewed ? (
          <>
            <span style={{ color: 'var(--text-secondary)', fontWeight: 500 }}>
              {principalCount} principal{principalCount !== 1 ? 's' : ''} reviewed
            </span>
            <span style={{ color: 'var(--text-muted)', margin: '0 4px' }}>·</span>
            {crit > 0 && <span style={{ color: 'var(--sev-critical)', fontWeight: 600 }}>{crit} CRIT</span>}
            {high > 0 && <span style={{ color: 'var(--sev-high)', fontWeight: 600 }}>{high} HIGH</span>}
            {med > 0 && <span style={{ color: 'var(--sev-medium)', fontWeight: 600 }}>{med} MED</span>}
            {low > 0 && <span style={{ color: 'var(--sev-low)', fontWeight: 600 }}>{low} LOW</span>}
            {findings.length === 0 && <span style={{ color: 'var(--bf-green)' }}>No issues found ✓</span>}
          </>
        ) : (
          <span>Run a review to analyse IAM permissions</span>
        )}
      </div>

    </div>
  )
}
