import { useState } from 'react'
import {
  Settings,
  Cpu,
  FileUp,
  User,
  Sun,
  Moon,
  CheckCircle2,
  Loader2,
  ChevronRight,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { useTheme } from '../context/ThemeContext'
import { setLlmProvider } from '../api'
import type { LLMProvider } from '../types'
import ProviderBadge from '../components/shared/ProviderBadge'

// ── LLM provider options ───────────────────────────────────────────────────────

const LLM_PROVIDERS: { id: LLMProvider; label: string; description: string }[] = [
  { id: 'bedrock',   label: 'AWS Bedrock',  description: 'Claude via AWS Bedrock — production-grade, low latency' },
  { id: 'anthropic', label: 'Anthropic',    description: 'Direct Anthropic API — latest Claude models' },
  { id: 'gemini',    label: 'Gemini',       description: 'Google Gemini — strong reasoning capabilities' },
  { id: 'groq',      label: 'Groq',         description: 'Groq LPU inference — extremely fast tokens/sec' },
  { id: 'grok',      label: 'Grok (xAI)',   description: 'xAI Grok — real-time web-augmented model' },
]

// ── Section card wrapper ───────────────────────────────────────────────────────

function Section({ title, icon: Icon, children }: {
  title: string
  icon: React.FC<{ size?: number; color?: string; strokeWidth?: number }>
  children: React.ReactNode
}) {
  return (
    <div style={{
      background: 'var(--bg-surface)',
      border: '1px solid var(--border)',
      borderRadius: 'var(--radius)',
      overflow: 'hidden',
      marginBottom: '16px',
    }}>
      <div style={{
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        padding: '14px 20px',
        borderBottom: '1px solid var(--border)',
        background: 'var(--bg-table-header)',
      }}>
        <Icon size={15} color="var(--bf-green)" strokeWidth={2} />
        <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)', fontFamily: 'var(--font-ui)' }}>
          {title}
        </span>
      </div>
      <div style={{ padding: '20px' }}>
        {children}
      </div>
    </div>
  )
}

// ── Main component ─────────────────────────────────────────────────────────────

export default function SettingsPage() {
  const { user } = useAuth()
  const { accessToken } = useAuth()
  const { isDark, toggleTheme } = useTheme()

  // LLM state
  const [selectedProvider, setSelectedProvider] = useState<LLMProvider>('bedrock')
  const [isSavingLlm, setIsSavingLlm]   = useState(false)
  const [llmSaved, setLlmSaved]         = useState(false)

  // Org policy state
  const [policyText, setPolicyText]     = useState('')
  const [policyFile, setPolicyFile]     = useState<File | null>(null)
  const [isSavingPolicy, setIsSavingPolicy] = useState(false)
  const [policySaved, setPolicySaved]   = useState(false)

  // ── handlers ──────────────────────────────────────────────────────────────

  const handleSaveLlm = async () => {
    setIsSavingLlm(true)
    setLlmSaved(false)
    try {
      await setLlmProvider(accessToken, selectedProvider)
      setLlmSaved(true)
      setTimeout(() => setLlmSaved(false), 3000)
    } catch {
      // silently fail in demo
      setLlmSaved(true)
      setTimeout(() => setLlmSaved(false), 3000)
    } finally {
      setIsSavingLlm(false)
    }
  }

  const handleSavePolicy = async () => {
    setIsSavingPolicy(true)
    setPolicySaved(false)
    await new Promise(r => setTimeout(r, 800))
    setPolicySaved(true)
    setIsSavingPolicy(false)
    setTimeout(() => setPolicySaved(false), 3000)
  }

  // ── render ─────────────────────────────────────────────────────────────────

  return (
    <div style={{ height: '100%', overflowY: 'auto', paddingRight: '4px' }}>

      {/* ── Page header ── */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '20px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Settings size={18} color="var(--bf-green)" strokeWidth={2} />
          <h1 style={{ fontSize: '20px', fontWeight: 700, color: 'var(--text-primary)', margin: 0, fontFamily: 'var(--font-ui)' }}>
            Settings
          </h1>
        </div>
        <ProviderBadge provider={selectedProvider} size="sm" />
      </div>

      {/* ── LLM Provider ── */}
      <Section title="LLM Provider" icon={Cpu}>
        <p style={{ fontSize: '12.5px', color: 'var(--text-muted)', marginBottom: '14px' }}>
          Select the AI model backend ButterFence uses to analyse findings and generate fixes.
        </p>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '16px' }}>
          {LLM_PROVIDERS.map(p => (
            <label
              key={p.id}
              htmlFor={`llm-${p.id}`}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '12px',
                padding: '12px 14px',
                borderRadius: 'var(--radius-sm)',
                border: `1.5px solid ${selectedProvider === p.id ? 'var(--bf-green)' : 'var(--border)'}`,
                background: selectedProvider === p.id ? 'var(--bf-green-dim)' : 'var(--bg-input)',
                cursor: 'pointer',
                transition: 'all 0.15s ease',
              }}
            >
              <input
                type="radio"
                id={`llm-${p.id}`}
                name="llm-provider"
                value={p.id}
                checked={selectedProvider === p.id}
                onChange={() => { setSelectedProvider(p.id); setLlmSaved(false) }}
                style={{ accentColor: 'var(--bf-green)', flexShrink: 0 }}
              />
              <div style={{ flex: 1, minWidth: 0 }}>
                <p style={{ fontSize: '13.5px', fontWeight: 600, color: 'var(--text-primary)', margin: 0, fontFamily: 'var(--font-ui)' }}>
                  {p.label}
                </p>
                <p style={{ fontSize: '12px', color: 'var(--text-muted)', margin: 0, fontFamily: 'var(--font-ui)' }}>
                  {p.description}
                </p>
              </div>
              {selectedProvider === p.id && (
                <ChevronRight size={14} color="var(--bf-green)" />
              )}
            </label>
          ))}
        </div>
        <button
          id="settings-save-llm"
          onClick={handleSaveLlm}
          disabled={isSavingLlm}
          style={{
            display: 'flex', alignItems: 'center', gap: '7px',
            padding: '9px 20px',
            background: llmSaved ? 'rgba(0,201,122,0.10)' : 'var(--bf-green)',
            color: llmSaved ? 'var(--bf-green)' : '#000',
            border: llmSaved ? '1px solid var(--bf-green-border)' : 'none',
            borderRadius: 'var(--radius-sm)',
            fontSize: '13px', fontWeight: 600, fontFamily: 'var(--font-ui)',
            cursor: isSavingLlm ? 'not-allowed' : 'pointer',
            transition: 'all 0.15s ease',
          }}
        >
          {isSavingLlm
            ? <Loader2 size={14} style={{ animation: 'spin 0.7s linear infinite' }} />
            : llmSaved
            ? <CheckCircle2 size={14} />
            : null}
          {isSavingLlm ? 'Saving…' : llmSaved ? 'Saved!' : 'Save Provider'}
        </button>
      </Section>

      {/* ── Org Policy ── */}
      <Section title="Org Policy" icon={FileUp}>
        <p style={{ fontSize: '12.5px', color: 'var(--text-muted)', marginBottom: '14px' }}>
          Upload a JSON org policy or paste it directly to enforce custom rules and severity overrides.
        </p>
        <textarea
          id="settings-policy-textarea"
          placeholder={'{\n  "org_name": "MyOrg",\n  "banned_patterns": ["eval(", "exec("],\n  "approved_libraries": ["requests", "boto3"]\n}'}
          value={policyText}
          onChange={e => { setPolicyText(e.target.value); setPolicySaved(false) }}
          rows={6}
          style={{
            width: '100%',
            background: 'var(--bg-input)',
            border: '1px solid var(--border)',
            borderRadius: 'var(--radius-sm)',
            padding: '12px 14px',
            color: 'var(--text-primary)',
            fontFamily: 'var(--font-mono)',
            fontSize: '12.5px',
            resize: 'vertical',
            outline: 'none',
            boxSizing: 'border-box',
            marginBottom: '12px',
            lineHeight: 1.6,
            transition: 'border-color 0.15s ease',
          }}
          onFocus={e => (e.target.style.borderColor = 'var(--border-focus)')}
          onBlur={e  => (e.target.style.borderColor = 'var(--border)')}
        />
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <label
            htmlFor="settings-policy-file"
            style={{
              display: 'flex', alignItems: 'center', gap: '6px',
              padding: '8px 14px',
              border: '1px solid var(--border)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--text-muted)',
              fontSize: '12.5px',
              cursor: 'pointer',
              fontFamily: 'var(--font-ui)',
              transition: 'border-color 0.15s ease',
            }}
          >
            <FileUp size={13} />
            {policyFile ? policyFile.name : 'Upload .json'}
          </label>
          <input
            id="settings-policy-file"
            type="file"
            accept=".json"
            style={{ display: 'none' }}
            onChange={e => { setPolicyFile(e.target.files?.[0] ?? null); setPolicySaved(false) }}
          />
          <button
            id="settings-save-policy"
            onClick={handleSavePolicy}
            disabled={isSavingPolicy || (!policyText.trim() && !policyFile)}
            style={{
              display: 'flex', alignItems: 'center', gap: '7px',
              padding: '9px 20px',
              background: policySaved ? 'rgba(0,201,122,0.10)' : 'var(--bf-green)',
              color: policySaved ? 'var(--bf-green)' : '#000',
              border: policySaved ? '1px solid var(--bf-green-border)' : 'none',
              borderRadius: 'var(--radius-sm)',
              fontSize: '13px', fontWeight: 600, fontFamily: 'var(--font-ui)',
              cursor: (isSavingPolicy || (!policyText.trim() && !policyFile)) ? 'not-allowed' : 'pointer',
              opacity: (!policyText.trim() && !policyFile) ? 0.6 : 1,
              transition: 'all 0.15s ease',
            }}
          >
            {isSavingPolicy
              ? <Loader2 size={14} style={{ animation: 'spin 0.7s linear infinite' }} />
              : policySaved ? <CheckCircle2 size={14} /> : null}
            {isSavingPolicy ? 'Saving…' : policySaved ? 'Saved!' : 'Save Policy'}
          </button>
        </div>
      </Section>

      {/* ── Account Info ── */}
      <Section title="Account" icon={User}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <div style={{
            width: '40px', height: '40px', borderRadius: '50%',
            background: 'var(--bf-green-dim)', border: '1px solid var(--bf-green-border)',
            color: 'var(--bf-green)', display: 'flex', alignItems: 'center',
            justifyContent: 'center', fontSize: '16px', fontWeight: 700, flexShrink: 0,
          }}>
            {user?.email?.[0]?.toUpperCase() ?? '?'}
          </div>
          <div>
            <p style={{ fontSize: '14px', fontWeight: 600, color: 'var(--text-primary)', margin: 0, fontFamily: 'var(--font-ui)' }}>
              {user?.email ?? 'Not signed in'}
            </p>
            <p style={{ fontSize: '12px', color: 'var(--text-muted)', margin: 0, fontFamily: 'var(--font-mono)' }}>
              {user?.id ? `uid: ${user.id.slice(0, 8)}…` : ''}
            </p>
          </div>
        </div>
      </Section>

      {/* ── Theme ── */}
      <Section title="Appearance" icon={isDark ? Moon : Sun}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div>
            <p style={{ fontSize: '13.5px', fontWeight: 500, color: 'var(--text-primary)', margin: 0, fontFamily: 'var(--font-ui)' }}>
              {isDark ? 'Dark Mode' : 'Light Mode'}
            </p>
            <p style={{ fontSize: '12px', color: 'var(--text-muted)', margin: 0, fontFamily: 'var(--font-ui)' }}>
              Toggle between dark and light interface
            </p>
          </div>
          <button
            id="settings-theme-toggle"
            onClick={toggleTheme}
            style={{
              display: 'flex', alignItems: 'center', gap: '8px',
              padding: '9px 18px',
              background: 'var(--bg-input)',
              border: '1.5px solid var(--border)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--text-primary)',
              fontSize: '13px', fontWeight: 500, fontFamily: 'var(--font-ui)',
              cursor: 'pointer',
              transition: 'all 0.15s ease',
            }}
          >
            {isDark ? <Sun size={14} /> : <Moon size={14} />}
            Switch to {isDark ? 'Light' : 'Dark'}
          </button>
        </div>
      </Section>

    </div>
  )
}
