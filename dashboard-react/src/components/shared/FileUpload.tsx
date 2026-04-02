/**
 * FileUpload — drag-and-drop + click-to-browse file upload widget.
 *
 * Props:
 *   id          unique HTML id (required for browser testing)
 *   accept      file accept string, e.g. ".tf,.yaml,.json"
 *   label       placeholder text shown when no file is selected
 *   file        currently selected File | null (controlled)
 *   onChange    called when user picks or drops a file
 *   disabled    lock the control (e.g. while scanning)
 *   compact     true → smaller height, less padding (for toolbar use)
 *
 * Design: matches the BF design system — dark surface, green accent
 * on file selected, green border on drag-over, mono filename display.
 */

import { useRef, useState, useCallback } from 'react'
import { Upload, X, FileText } from 'lucide-react'

interface FileUploadProps {
  id: string
  accept?: string
  label?: string
  file: File | null
  onChange: (file: File | null) => void
  disabled?: boolean
  compact?: boolean
}

export default function FileUpload({
  id,
  accept,
  label = 'Upload a file or drag & drop here',
  file,
  onChange,
  disabled = false,
  compact = false,
}: FileUploadProps) {
  const inputRef = useRef<HTMLInputElement>(null)
  const [isDragging, setIsDragging] = useState(false)

  // ── drag handlers ─────────────────────────────────────────────────────────

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    if (!disabled) setIsDragging(true)
  }, [disabled])

  const handleDragLeave = useCallback(() => {
    setIsDragging(false)
  }, [])

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setIsDragging(false)
    if (disabled) return
    const dropped = e.dataTransfer.files?.[0]
    if (dropped) onChange(dropped)
  }, [disabled, onChange])

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    onChange(e.target.files?.[0] ?? null)
    // Reset so same file can be re-selected
    e.target.value = ''
  }

  const handleClear = (e: React.MouseEvent) => {
    e.stopPropagation()
    onChange(null)
  }

  // ── styles ────────────────────────────────────────────────────────────────

  const hasFile = file !== null
  const isActive = isDragging && !disabled

  const containerStyle: React.CSSProperties = {
    flex: 1,
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    background: isActive
      ? 'var(--bf-green-dim)'
      : hasFile
      ? 'rgba(0,201,122,0.05)'
      : 'var(--bg-input)',
    border: `1.5px ${isActive ? 'dashed' : 'solid'} ${
      isActive
        ? 'var(--bf-green)'
        : hasFile
        ? 'var(--bf-green-border)'
        : 'var(--border)'
    }`,
    borderRadius: 'var(--radius-sm)',
    padding: compact ? '8px 12px' : '10px 14px',
    color: hasFile ? 'var(--bf-green)' : 'var(--text-muted)',
    fontFamily: 'var(--font-mono)',
    fontSize: '13px',
    cursor: disabled ? 'not-allowed' : 'pointer',
    transition: 'all 0.15s ease',
    opacity: disabled ? 0.6 : 1,
    userSelect: 'none',
    minWidth: 0,
  }

  return (
    <>
      {/* Hidden native input */}
      <input
        ref={inputRef}
        type="file"
        id={id}
        accept={accept}
        style={{ display: 'none' }}
        onChange={handleInputChange}
        disabled={disabled}
      />

      {/* Drop zone / click target */}
      <div
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-label={label}
        style={containerStyle}
        onClick={() => !disabled && inputRef.current?.click()}
        onKeyDown={e => !disabled && (e.key === 'Enter' || e.key === ' ') && inputRef.current?.click()}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        {/* Icon */}
        {hasFile ? (
          <FileText size={14} style={{ flexShrink: 0, color: 'var(--bf-green)' }} />
        ) : (
          <Upload size={14} style={{ flexShrink: 0 }} />
        )}

        {/* Filename or placeholder */}
        <span style={{
          flex: 1,
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          whiteSpace: 'nowrap',
        }}>
          {file ? file.name : (isActive ? 'Drop to upload…' : label)}
        </span>

        {/* File size badge */}
        {hasFile && (
          <span style={{
            fontSize: '11px',
            color: 'var(--text-muted)',
            fontFamily: 'var(--font-mono)',
            flexShrink: 0,
          }}>
            {(file!.size / 1024).toFixed(1)} KB
          </span>
        )}

        {/* Clear button */}
        {hasFile && !disabled && (
          <button
            id={`${id}-clear`}
            type="button"
            onClick={handleClear}
            aria-label="Clear file"
            style={{
              display: 'flex',
              alignItems: 'center',
              background: 'none',
              border: 'none',
              cursor: 'pointer',
              padding: '2px',
              color: 'var(--text-muted)',
              flexShrink: 0,
              borderRadius: '50%',
              transition: 'color 0.12s ease',
            }}
            onMouseEnter={e => (e.currentTarget.style.color = '#ef4444')}
            onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-muted)')}
          >
            <X size={13} />
          </button>
        )}
      </div>
    </>
  )
}
