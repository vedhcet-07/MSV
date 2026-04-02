import { useState } from 'react'
import {
  FileCode2,
  XCircle,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { scanAll, startVerify, suggestCodeFix } from '../api'
import type { CloudFinding, ScanAllResult, CodeFixResponse } from '../types'
import ScanButton from '../components/shared/ScanButton'
import EmptyState from '../components/shared/EmptyState'
import FindingsTable from '../components/shared/FindingsTable'
import type { TableColumn } from '../components/shared/FindingsTable'
import FileUpload from '../components/shared/FileUpload'
import VerifyPanel from '../components/shared/VerifyPanel'
import { getSeverityRank } from '../utils/severity'

// ── Types ─────────────────────────────────────────────────────────────────────

type Tab = 'findings' | 'raw' | 'diff'

// ── Column definitions ─────────────────────────────────────────────────────────

const COLUMNS: TableColumn<CloudFinding>[] = [
  { key: 'severity', label: 'Severity', type: 'severity' },
  { key: 'cvss', label: 'CVSS', type: 'cvss' },
  { key: 'resource', label: 'Resource', type: 'mono' },
  { key: 'title', label: 'Finding', type: 'text' },
  { key: 'fix', label: 'Fix', type: 'fix' },
]

// ── Summary severity counts ────────────────────────────────────────────────────

function sevCount(findings: CloudFinding[], sev: string) {
  return findings.filter(f => f.severity === sev).length
}

// ── Main component ─────────────────────────────────────────────────────────────

export default function OverviewPage() {
  const { accessToken } = useAuth()

  // scan state
  const [codeFile, setCodeFile] = useState<File | null>(null)
  const [isScanning, setIsScanning] = useState(false)
  const [scanResult, setScanResult] = useState<ScanAllResult | null>(null)
  const [scanError, setScanError] = useState<string | null>(null)

  // tab + verify state
  const [activeTab, setActiveTab] = useState<Tab>('findings')
  const [isVerifying, setIsVerifying] = useState(false)
  const [verifyDone, setVerifyDone] = useState(false)
  const [verifyError, setVerifyError] = useState<string | null>(null)

  // LLM fix state
  const [llmFix, setLlmFix] = useState<CodeFixResponse | null>(null)
  const [isFixing, setIsFixing] = useState(false)

  // derived — merge all finding types (code + iac + iam)
  const findings: CloudFinding[] = scanResult
    ? [...scanResult.code, ...scanResult.iac, ...scanResult.iam].sort((a, b) => getSeverityRank(a.severity) - getSeverityRank(b.severity))
    : []
  const rawOutput = scanResult
    ? `Scan completed in ${scanResult.elapsed_ms}ms\nTotal findings: ${scanResult.total}\n\n` +
    findings.map(f => `[${f.severity}] ${f.title}\n  Resource: ${f.resource}\n  CVSS: ${f.cvss}\n  Fix: ${f.fix}`).join('\n\n')
    : ''


  // ── handlers ────────────────────────────────────────────────────────────────

  const handleScan = async () => {
    if (!codeFile) {
      setScanError('Please upload a code file first.')
      return
    }
    setIsScanning(true)
    setScanError(null)
    setVerifyDone(false)
    try {
      const result = await scanAll(accessToken, codeFile, undefined, false)
      setScanResult(result)
      setActiveTab('findings')
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Scan failed')
    } finally {
      setIsScanning(false)
    }
  }

  const handleVerify = async () => {
    setIsVerifying(true)
    setVerifyError(null)
    setVerifyDone(false)
    try {
      await startVerify('demo-key', 5)
      setVerifyDone(true)
    } catch (err) {
      setVerifyDone(true)
      setVerifyError(err instanceof Error ? err.message : 'Verification failed')
    } finally {
      setIsVerifying(false)
    }
  }

  const hasScanned = scanResult !== null

  // ── render ──────────────────────────────────────────────────────────────────

  return (
    <div className="bf-panel">

      {/* ── Header ── */}
      <div className="bf-panel-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <FileCode2 size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 className="bf-panel-title">Code Scan</h1>
        </div>
        <div className="bf-tabs">
          {(['findings', 'raw', 'diff'] as Tab[]).map(tab => (
            <button
              key={tab}
              id={`codescan-tab-${tab}`}
              className={`bf-tab-btn${activeTab === tab ? ' active' : ''}`}
              onClick={() => setActiveTab(tab)}
            >
              {tab === 'findings' && hasScanned
                ? <><span>Findings</span><span className="bf-tab-badge">{findings.length}</span></>
                : tab.charAt(0).toUpperCase() + tab.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {/* ── Input row ── */}
      <div className="bf-input-row">
        <FileUpload
          id="codescan-file-input"
          accept=".py,.js,.ts,.go,.java,.rb,.rs,.php,.c,.cpp,.cs,.yaml,.json"
          label="Upload source file (.py, .js, .ts, .go …)"
          file={codeFile}
          onChange={f => { setCodeFile(f); setScanError(null) }}
          disabled={isScanning}
        />

        <ScanButton
          id="codescan-scan-btn"
          isLoading={isScanning}
          onClick={handleScan}
          label="Scan"
        />
      </div>

      {/* ── Error banner ── */}
      {scanError && (
        <div style={{
          display: 'flex', alignItems: 'center', gap: '8px',
          padding: '10px 24px', background: 'rgba(239,68,68,0.08)',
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
          <EmptyState icon={FileCode2} message="Upload a source file and click Scan to find vulnerabilities" />
        )}

        {isScanning && (
          <div className="bf-scanning-state">
            <div className="bf-spinner" style={{ width: 28, height: 28 }} />
            <p className="bf-scanning-state-text">Scanning for vulnerabilities…</p>
          </div>
        )}

        {hasScanned && !isScanning && (
          <>
            {/* Findings tab */}
            {activeTab === 'findings' && (
              <FindingsTable<CloudFinding>
                columns={COLUMNS}
                rows={findings}
                emptyMessage="No code vulnerabilities found. Great job!"
              />
            )}

            {/* Raw output tab */}
            {activeTab === 'raw' && (
              <div style={{ padding: '16px 20px', height: '100%', boxSizing: 'border-box' }}>
                <pre className="bf-code-block">
                  {rawOutput}
                  <span className="bf-terminal-cursor" />
                </pre>
              </div>
            )}

            {/* Diff/Fix tab */}
            {activeTab === 'diff' && (
              <div style={{ padding: '24px', height: '100%', boxSizing: 'border-box', overflowY: 'auto' }}>
                {!llmFix && !isFixing && (
                  <button
                    onClick={async () => {
                      if (!codeFile) return;
                      setIsFixing(true);
                      try {
                        const content = await codeFile.text();
                        const mappedFindings = findings.map(f => ({
                          rule_id: f.type || 'unknown',
                          message: f.title,
                          severity: f.severity,
                          start_line: f.line || 0,
                          end_line: f.line || 0,
                          detail: f.detail
                        }));
                        const result = await suggestCodeFix({
                          file_content: content,
                          file_path: codeFile.name,
                          findings: mappedFindings
                        }, accessToken!);
                        setLlmFix(result);
                      } catch (e: any) {
                        setScanError("LLM Fix failed: " + e.message);
                      } finally {
                        setIsFixing(false);
                      }
                    }}
                    style={{ background: 'var(--bf-green)', color: '#000', padding: '10px 16px', borderRadius: '6px', fontWeight: 600, border: 'none', cursor: 'pointer' }}>
                    Generate Live LLM Fix
                  </button>
                )}
                {isFixing && <p style={{ color: 'var(--text-muted)' }}>🤖 Brainstorming fixes with Llama 3 on Bedrock...</p>}

                {llmFix && (
                  <div>
                    <h3 style={{ color: 'var(--text-primary)', marginBottom: 8 }}>Summary</h3>
                    <p style={{ color: 'var(--text-muted)', marginBottom: 16 }}>{llmFix.summary}</p>
                    <h3 style={{ color: 'var(--text-primary)', marginBottom: 8 }}>Rationale</h3>
                    <p style={{ color: 'var(--text-muted)', marginBottom: 24, whiteSpace: 'pre-line' }}>{llmFix.rationale}</p>
                    {llmFix.edits.length > 0 && <h3 style={{ color: 'var(--text-primary)', marginBottom: 8 }}>Proposed Edits:</h3>}
                    {llmFix.edits.map((e, idx) => (
                      <div key={idx} style={{ marginBottom: 16 }}>
                        <p style={{ fontFamily: 'var(--font-mono)', fontSize: 12, marginBottom: 8, color: 'var(--bf-green)' }}>Line {e.start_line} - {e.end_line}:</p>
                        <pre className="bf-code-block">{e.replacement}</pre>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* ── Verify / auto-patch footer bar ── */}
      <VerifyPanel
        hasScanned={hasScanned}
        critCount={sevCount(findings, 'CRITICAL')}
        highCount={sevCount(findings, 'HIGH')}
        medCount={sevCount(findings, 'MEDIUM')}
        lowCount={sevCount(findings, 'LOW')}
        isVerifying={isVerifying}
        verifyDone={verifyDone}
        verifyError={verifyError}
        onVerify={handleVerify}
        onDismiss={() => { setVerifyDone(false); setVerifyError(null) }}
      />

    </div>
  )
}
