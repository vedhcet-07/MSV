/**
 * VerifyPanel — shows the result of a verification / auto-patch run.
 *
 * Displays:
 *   • Idle state:   counts of findings by severity + "Run Verify" button
 *   • Running:      spinner + animated progress bar
 *   • Done (pass):  green checkmark + "Verification complete" + re-run button
 *   • Done (fail):  red X  + error message + re-run button
 *
 * Props:
 *   hasScanned       whether a scan result is available
 *   critCount        number of CRITICAL findings (for idle display)
 *   highCount        HIGH
 *   medCount         MEDIUM
 *   lowCount         LOW
 *   isVerifying      true while the async verify call is running
 *   verifyDone       true once verification completed
 *   verifyError      optional error string (shown in red)
 *   onVerify         callback to trigger verification
 *   onDismiss        callback to reset verifyDone (allows re-run)
 */

import { RefreshCw, CheckCircle2, XCircle, ShieldCheck, AlertTriangle } from 'lucide-react'

interface VerifyPanelProps {
  hasScanned: boolean
  critCount?: number
  highCount?: number
  medCount?: number
  lowCount?: number
  isVerifying: boolean
  verifyDone: boolean
  verifyError?: string | null
  onVerify: () => void
  onDismiss?: () => void
}

// ── Progress bar (shown during verify) ────────────────────────────────────────

function ProgressBar() {
  return (
    <div style={{
      height: '3px',
      background: 'var(--border)',
      borderRadius: '2px',
      overflow: 'hidden',
      flex: 1,
      maxWidth: '160px',
    }}>
      <div style={{
        height: '100%',
        background: 'var(--bf-green)',
        borderRadius: '2px',
        animation: 'progressFill 2.5s ease-in-out forwards',
      }} />
    </div>
  )
}

// ── Severity pill (idle display) ───────────────────────────────────────────────

function SevPill({ count, label, color }: { count: number; label: string; color: string }) {
  if (count === 0) return null
  return (
    <span style={{
      fontSize: '12px',
      fontWeight: 600,
      color,
      fontFamily: 'var(--font-ui)',
    }}>
      {count} {label}
    </span>
  )
}

// ── Main ───────────────────────────────────────────────────────────────────────

export default function VerifyPanel({
  hasScanned,
  critCount = 0,
  highCount = 0,
  medCount = 0,
  lowCount = 0,
  isVerifying,
  verifyDone,
  verifyError,
  onVerify,
  onDismiss,
}: VerifyPanelProps) {

  const hasIssues = critCount + highCount + medCount + lowCount > 0

  return (
    <div className="bf-verify-bar" id="verify-panel">

      {/* ── Left: label ── */}
      <div className="bf-verify-label">
        <ShieldCheck size={13} color={verifyDone && !verifyError ? 'var(--bf-green)' : 'var(--text-muted)'} />
        <span className="bf-verify-label-text">
          Auto-patch
        </span>
      </div>

      {/* ── Middle: status / counts ── */}
      <div className="bf-verify-result" style={{ flex: 1 }}>
        {isVerifying && (
          <>
            <RefreshCw
              size={13}
              color="var(--bf-green)"
              style={{ animation: 'spin 0.7s linear infinite', flexShrink: 0 }}
            />
            <span style={{ fontSize: '12.5px', color: 'var(--text-secondary)' }}>
              Verifying…
            </span>
            <ProgressBar />
          </>
        )}

        {!isVerifying && verifyDone && !verifyError && (
          <>
            <CheckCircle2
              size={13}
              color="var(--bf-green)"
              style={{ animation: 'successPop 0.3s ease', flexShrink: 0 }}
            />
            <span style={{ fontSize: '12.5px', color: 'var(--bf-green)', fontWeight: 500 }}>
              Verification complete
            </span>
          </>
        )}

        {!isVerifying && verifyDone && verifyError && (
          <>
            <XCircle size={13} color="#ef4444" style={{ flexShrink: 0 }} />
            <span style={{ fontSize: '12.5px', color: '#ef4444' }}>
              {verifyError}
            </span>
          </>
        )}

        {!isVerifying && !verifyDone && (
          hasScanned ? (
            <span style={{ fontSize: '12.5px', color: 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              {hasIssues ? (
                <>
                  <AlertTriangle size={12} color="var(--sev-high)" />
                  <SevPill count={critCount} label="CRIT"   color="var(--sev-critical)" />
                  <SevPill count={highCount} label="HIGH"   color="var(--sev-high)" />
                  <SevPill count={medCount}  label="MED"    color="var(--sev-medium)" />
                  <SevPill count={lowCount}  label="LOW"    color="var(--sev-low)" />
                </>
              ) : (
                <span style={{ color: 'var(--bf-green)', fontWeight: 500 }}>All clear ✓</span>
              )}
            </span>
          ) : (
            <span style={{ fontSize: '12.5px', color: 'var(--text-muted)' }}>
              Run a scan to see results
            </span>
          )
        )}
      </div>

      {/* ── Right: button ── */}
      <div style={{ display: 'flex', gap: '8px', flexShrink: 0 }}>
        {verifyDone && onDismiss && (
          <button
            id="verify-panel-dismiss"
            type="button"
            onClick={onDismiss}
            style={{
              padding: '6px 12px',
              border: '1.5px solid var(--border)',
              borderRadius: '7px',
              background: 'transparent',
              color: 'var(--text-muted)',
              fontSize: '12px',
              fontFamily: 'var(--font-ui)',
              cursor: 'pointer',
              transition: 'border-color 0.15s ease',
            }}
          >
            Dismiss
          </button>
        )}

        <button
          id="verify-panel-run-btn"
          type="button"
          className="bf-verify-btn"
          onClick={onVerify}
          disabled={!hasScanned || isVerifying}
          aria-label="Re-run verification"
        >
          <RefreshCw
            size={13}
            style={isVerifying ? { animation: 'spin 0.7s linear infinite' } : undefined}
          />
          {verifyDone ? 'Re-run' : 'Run Verify'}
        </button>
      </div>

    </div>
  )
}
