/**
 * CodeFixModal — Phase 3
 *
 * Shows the LLM-generated code fix for a set of findings on a single file.
 * Displays:
 *   - Summary and rationale from the LLM
 *   - Each code edit as a diff (original → replacement)
 *   - One-click "Copy replacement" per edit
 *   - Policy references the LLM honoured
 *
 * This is a DRY RUN — no files are written by clicking any button.
 */

import { useEffect, useRef, useState } from 'react'
import type { CodeFixResponse, CodeEdit } from '../../types'

interface Props {
  filePath: string
  response: CodeFixResponse | null
  loading: boolean
  error: string | null
  onClose: () => void
}

export default function CodeFixModal({ filePath, response, loading, error, onClose }: Props) {
  const overlayRef = useRef<HTMLDivElement>(null)
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null)

  // Close on Escape
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const copyEdit = (edit: CodeEdit, idx: number) => {
    navigator.clipboard.writeText(edit.replacement).then(() => {
      setCopiedIdx(idx)
      setTimeout(() => setCopiedIdx(null), 2000)
    })
  }

  return (
    <div ref={overlayRef} style={styles.overlay} onClick={e => { if (e.target === overlayRef.current) onClose() }}>
      <div style={styles.modal}>
        {/* Header */}
        <div style={styles.header}>
          <div style={styles.headerLeft}>
            <span style={styles.icon}>🛠️</span>
            <div>
              <div style={styles.title}>Suggested Fix</div>
              <div style={styles.subtitle}>{filePath}</div>
            </div>
          </div>
          <button id="code-fix-modal-close" style={styles.closeBtn} onClick={onClose}>✕</button>
        </div>

        {/* Body */}
        <div style={styles.body}>
          {/* Loading state */}
          {loading && (
            <div style={styles.center}>
              <div style={styles.spinner} />
              <p style={styles.loadingText}>Generating fix with AI…</p>
            </div>
          )}

          {/* Error state */}
          {!loading && error && (
            <div style={styles.errBox}>
              <span style={{ fontSize: '18px' }}>⚠️</span>
              <p style={{ margin: 0, color: 'var(--text-primary)' }}>{error}</p>
            </div>
          )}

          {/* Result state */}
          {!loading && !error && response && (
            <>
              {/* Summary */}
              {response.summary && (
                <div style={styles.summaryBox}>
                  <p style={styles.summaryLabel}>Summary</p>
                  <p style={styles.summaryText}>{response.summary}</p>
                </div>
              )}

              {/* Rationale */}
              {response.rationale && (
                <div style={styles.section}>
                  <p style={styles.sectionLabel}>Rationale</p>
                  <p style={styles.rationaleText}>{response.rationale}</p>
                </div>
              )}

              {/* Edits */}
              {response.edits.length > 0 && (
                <div style={styles.section}>
                  <p style={styles.sectionLabel}>
                    {response.edits.length} Edit{response.edits.length > 1 ? 's' : ''} suggested
                    <span style={styles.dryRunBadge}>DRY RUN — copy only</span>
                  </p>
                  {response.edits.map((edit, idx) => (
                    <div key={idx} style={styles.editCard}>
                      <div style={styles.editHeader}>
                        <span style={styles.editMeta}>
                          Lines {edit.start_line}–{edit.end_line} in <code style={styles.codePath}>{edit.path}</code>
                        </span>
                        <button
                          id={`code-fix-copy-${idx}`}
                          style={styles.copyBtn}
                          onClick={() => copyEdit(edit, idx)}
                        >
                          {copiedIdx === idx ? '✓ Copied' : 'Copy'}
                        </button>
                      </div>
                      <pre style={styles.codeBlock}>{edit.replacement}</pre>
                    </div>
                  ))}
                </div>
              )}

              {/* Policy references */}
              {response.policy_references.length > 0 && (
                <div style={styles.section}>
                  <p style={styles.sectionLabel}>Policy references honoured</p>
                  <div style={styles.tagsRow}>
                    {response.policy_references.map((ref, i) => (
                      <span key={i} style={styles.policyTag}>{ref}</span>
                    ))}
                  </div>
                </div>
              )}

              {/* Empty edits */}
              {response.edits.length === 0 && (
                <div style={styles.center}>
                  <p style={{ color: 'var(--text-muted)' }}>No edits suggested. The file may already be clean.</p>
                </div>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div style={styles.footer}>
          <span style={styles.footerNote}>⚠️ AI-generated — review all changes before applying.</span>
          <button id="code-fix-modal-done" style={styles.doneBtn} onClick={onClose}>Done</button>
        </div>
      </div>
    </div>
  )
}

// ── Styles ────────────────────────────────────────────────────────────────────

const styles: Record<string, React.CSSProperties> = {
  overlay: {
    position: 'fixed', inset: 0,
    background: 'rgba(0,0,0,0.65)',
    backdropFilter: 'blur(3px)',
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    zIndex: 1000,
  },
  modal: {
    background: 'var(--bg-surface)',
    border: '1px solid var(--border)',
    borderRadius: '14px',
    width: 'min(780px, 96vw)',
    maxHeight: '88vh',
    display: 'flex', flexDirection: 'column',
    boxShadow: '0 24px 80px rgba(0,0,0,0.5)',
    overflow: 'hidden',
  },
  header: {
    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
    padding: '18px 22px 14px',
    borderBottom: '1px solid var(--border)',
  },
  headerLeft: { display: 'flex', alignItems: 'center', gap: '12px' },
  icon: { fontSize: '22px' },
  title: { fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', fontFamily: 'var(--font-ui)' },
  subtitle: { fontSize: '12px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', marginTop: '2px' },
  closeBtn: {
    background: 'transparent', border: 'none', cursor: 'pointer',
    color: 'var(--text-muted)', fontSize: '18px', lineHeight: 1, padding: '4px 6px',
  },
  body: { flex: 1, overflowY: 'auto', padding: '20px 22px', display: 'flex', flexDirection: 'column', gap: '18px' },
  center: { display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '12px', padding: '40px 0' },
  spinner: {
    width: '32px', height: '32px',
    border: '3px solid var(--border)', borderTopColor: 'var(--bf-green)',
    borderRadius: '50%',
    animation: 'spin 0.8s linear infinite',
  },
  loadingText: { color: 'var(--text-muted)', fontSize: '13px', fontFamily: 'var(--font-ui)' },
  errBox: {
    display: 'flex', gap: '12px', alignItems: 'flex-start',
    background: 'rgba(255,60,60,0.08)', border: '1px solid rgba(255,60,60,0.25)',
    borderRadius: '10px', padding: '16px',
  },
  summaryBox: {
    background: 'var(--bf-green-dim)', border: '1px solid var(--bf-green-border)',
    borderRadius: '10px', padding: '14px 16px',
  },
  summaryLabel: { fontSize: '10px', fontWeight: 600, letterSpacing: '0.08em', textTransform: 'uppercase', color: 'var(--bf-green)', margin: '0 0 6px', fontFamily: 'var(--font-ui)' },
  summaryText: { fontSize: '13.5px', color: 'var(--text-primary)', margin: 0, lineHeight: 1.6 },
  section: { display: 'flex', flexDirection: 'column', gap: '10px' },
  sectionLabel: {
    fontSize: '10px', fontWeight: 600, letterSpacing: '0.08em', textTransform: 'uppercase',
    color: 'var(--text-muted)', margin: 0, display: 'flex', alignItems: 'center', gap: '10px',
    fontFamily: 'var(--font-ui)',
  },
  rationaleText: { fontSize: '13px', color: 'var(--text-secondary)', margin: 0, lineHeight: 1.65 },
  dryRunBadge: {
    fontSize: '10px', background: 'rgba(250,200,80,0.15)', border: '1px solid rgba(250,200,80,0.4)',
    color: '#f0c040', borderRadius: '5px', padding: '2px 8px', textTransform: 'none', letterSpacing: 0, fontWeight: 500,
  },
  editCard: {
    background: 'var(--bg-code, #0d1117)', border: '1px solid var(--border)',
    borderRadius: '10px', overflow: 'hidden',
  },
  editHeader: {
    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
    padding: '10px 14px', borderBottom: '1px solid var(--border)',
    background: 'rgba(255,255,255,0.03)',
  },
  editMeta: { fontSize: '12px', color: 'var(--text-muted)', fontFamily: 'var(--font-ui)' },
  codePath: { fontFamily: 'var(--font-mono)', fontSize: '11.5px', background: 'none', color: 'var(--text-secondary)' },
  copyBtn: {
    background: 'var(--bf-green-dim)', border: '1px solid var(--bf-green-border)',
    color: 'var(--bf-green)', borderRadius: '6px', padding: '4px 12px',
    fontSize: '12px', cursor: 'pointer', fontFamily: 'var(--font-ui)', fontWeight: 600, transition: 'all 0.12s',
  },
  codeBlock: {
    margin: 0, padding: '14px 16px',
    color: '#a9b7c6', fontFamily: 'var(--font-mono)', fontSize: '12.5px',
    lineHeight: 1.55, whiteSpace: 'pre-wrap', wordBreak: 'break-all',
    overflowX: 'auto', background: 'transparent',
  },
  tagsRow: { display: 'flex', flexWrap: 'wrap', gap: '8px' },
  policyTag: {
    fontSize: '11px', background: 'rgba(120,100,255,0.15)', border: '1px solid rgba(120,100,255,0.35)',
    color: '#a090ff', borderRadius: '5px', padding: '3px 10px', fontFamily: 'var(--font-mono)',
  },
  footer: {
    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
    padding: '14px 22px', borderTop: '1px solid var(--border)',
    background: 'rgba(255,255,255,0.02)',
  },
  footerNote: { fontSize: '11.5px', color: 'var(--text-muted)', fontFamily: 'var(--font-ui)' },
  doneBtn: {
    background: 'var(--bf-green)', color: '#000', border: 'none', borderRadius: '8px',
    padding: '8px 22px', fontSize: '13px', fontWeight: 700, cursor: 'pointer', fontFamily: 'var(--font-ui)',
  },
}
