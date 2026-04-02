import { getSeverityStyle } from '../../utils/severity'

interface SeverityBadgeProps {
  severity: string
}

export default function SeverityBadge({ severity }: SeverityBadgeProps) {
  const { bg, color, border } = getSeverityStyle(severity)
  return (
    <span
      style={{
        display: 'inline-block',
        padding: '2px 8px',
        borderRadius: '999px',
        fontSize: '11px',
        fontWeight: 600,
        letterSpacing: '0.04em',
        whiteSpace: 'nowrap',
        fontFamily: 'var(--font-ui)',
        background: bg,
        color,
        border: `1px solid ${border}`,
      }}
    >
      {severity?.toUpperCase()}
    </span>
  )
}
