import { Loader2 } from 'lucide-react'

interface ScanButtonProps {
  isLoading: boolean
  onClick: () => void
  label?: string
  disabled?: boolean
  id?: string
}

export default function ScanButton({
  isLoading,
  onClick,
  label = 'Scan',
  disabled = false,
  id,
}: ScanButtonProps) {
  return (
    <button
      id={id}
      className="bf-scan-btn"
      onClick={onClick}
      disabled={isLoading || disabled}
      type="button"
    >
      {isLoading ? (
        <Loader2
          size={14}
          style={{ animation: 'spin 0.7s linear infinite', flexShrink: 0 }}
        />
      ) : (
        <span className="bf-scan-btn-dot" />
      )}
      {isLoading ? 'Scanning…' : label}
    </button>
  )
}
