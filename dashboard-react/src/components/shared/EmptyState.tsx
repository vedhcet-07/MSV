import type { LucideIcon } from 'lucide-react'
import { Shield } from 'lucide-react'

interface EmptyStateProps {
  icon?: LucideIcon
  message?: string
}

export default function EmptyState({
  icon: Icon = Shield,
  message = 'Enter a repository URL and click Scan',
}: EmptyStateProps) {
  return (
    <div className="bf-empty-state">
      <Icon
        size={40}
        className="bf-empty-state-icon"
        strokeWidth={1.5}
        color="var(--text-muted)"
        style={{ opacity: 0.3 }}
      />
      <p className="bf-empty-state-text">{message}</p>
    </div>
  )
}
