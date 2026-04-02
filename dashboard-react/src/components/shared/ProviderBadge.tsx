/**
 * ProviderBadge — displays the active LLM provider with an icon and colour.
 *
 * Used in:
 *   • SettingsPage header (shows currently selected provider)
 *   • Sidebar footer (persistent provider indicator)
 *   • Any page that calls the LLM (Overview, IaC Scan, IAM Review)
 *
 * Props:
 *   provider   LLMProvider value (bedrock | anthropic | gemini | groq | grok)
 *   size       'sm' | 'md' (default 'md') — controls padding + font size
 *   showLabel  show text label alongside the icon (default true)
 *   interactive make it look clickable (cursor: pointer, hover effect)
 *   onClick    click handler (used in sidebar for quick nav to settings)
 *
 * Each provider gets a unique brand colour so users can identify them at a
 * glance without reading the label text.
 */

import type { LLMProvider } from '../../types'

// ── Provider meta ─────────────────────────────────────────────────────────────

interface ProviderMeta {
  label: string
  shortLabel: string    // used in 'sm' size
  color: string         // text + border
  bgColor: string       // pill background
  icon: string          // emoji / single-char icon
}

const PROVIDER_META: Record<LLMProvider, ProviderMeta> = {
  bedrock: {
    label: 'AWS Bedrock',
    shortLabel: 'Bedrock',
    color: '#ff9900',
    bgColor: 'rgba(255,153,0,0.10)',
    icon: '☁️',
  },
  anthropic: {
    label: 'Anthropic',
    shortLabel: 'Claude',
    color: '#c47a3d',
    bgColor: 'rgba(196,122,61,0.10)',
    icon: '⚡',
  },
  gemini: {
    label: 'Gemini',
    shortLabel: 'Gemini',
    color: '#4285f4',
    bgColor: 'rgba(66,133,244,0.10)',
    icon: '✦',
  },
  groq: {
    label: 'Groq',
    shortLabel: 'Groq',
    color: '#f55036',
    bgColor: 'rgba(245,80,54,0.10)',
    icon: '⚡',
  },
  grok: {
    label: 'Grok (xAI)',
    shortLabel: 'Grok',
    color: '#9b59b6',
    bgColor: 'rgba(155,89,182,0.10)',
    icon: '🤖',
  },
}

// ── Size config ───────────────────────────────────────────────────────────────

const SIZE_CONFIG = {
  sm: { fontSize: '11px', padding: '2px 8px', iconSize: '12px', gap: '5px' },
  md: { fontSize: '12.5px', padding: '4px 12px', iconSize: '14px', gap: '6px' },
}

// ── Component ─────────────────────────────────────────────────────────────────

interface ProviderBadgeProps {
  provider: LLMProvider
  size?: 'sm' | 'md'
  showLabel?: boolean
  interactive?: boolean
  onClick?: () => void
}

export default function ProviderBadge({
  provider,
  size = 'md',
  showLabel = true,
  interactive = false,
  onClick,
}: ProviderBadgeProps) {
  const meta = PROVIDER_META[provider]
  const cfg  = SIZE_CONFIG[size]

  if (!meta) return null

  const label = size === 'sm' ? meta.shortLabel : meta.label

  return (
    <span
      id={`provider-badge-${provider}`}
      role={interactive || onClick ? 'button' : undefined}
      tabIndex={interactive || onClick ? 0 : undefined}
      onClick={onClick}
      onKeyDown={e => onClick && (e.key === 'Enter' || e.key === ' ') && onClick()}
      title={`Active LLM provider: ${meta.label}`}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: cfg.gap,
        padding: cfg.padding,
        borderRadius: '999px',
        border: `1px solid ${meta.color}33`,
        background: meta.bgColor,
        color: meta.color,
        fontSize: cfg.fontSize,
        fontWeight: 600,
        fontFamily: 'var(--font-ui)',
        lineHeight: 1,
        whiteSpace: 'nowrap',
        cursor: interactive || onClick ? 'pointer' : 'default',
        transition: 'all 0.15s ease',
        userSelect: 'none',
        flexShrink: 0,
      }}
      onMouseEnter={e => {
        if (interactive || onClick) {
          ;(e.currentTarget as HTMLSpanElement).style.borderColor = `${meta.color}66`
          ;(e.currentTarget as HTMLSpanElement).style.background  = `${meta.bgColor.slice(0, -4)}18)`
        }
      }}
      onMouseLeave={e => {
        if (interactive || onClick) {
          ;(e.currentTarget as HTMLSpanElement).style.borderColor = `${meta.color}33`
          ;(e.currentTarget as HTMLSpanElement).style.background  = meta.bgColor
        }
      }}
    >
      <span
        role="img"
        aria-hidden="true"
        style={{ fontSize: cfg.iconSize, lineHeight: 1 }}
      >
        {meta.icon}
      </span>
      {showLabel && <span>{label}</span>}
    </span>
  )
}

// ── Re-export meta so pages can build their own provider picker ────────────────
export { PROVIDER_META }
export type { ProviderMeta }
