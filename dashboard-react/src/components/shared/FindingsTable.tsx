import type { ReactNode } from 'react'
import SeverityBadge from './SeverityBadge'
import { getCvssColor } from '../../utils/severity'

// ── Column definition ──────────────────────────────────────────────────────

export type ColumnType = 'severity' | 'cvss' | 'mono' | 'fix' | 'text'

export interface TableColumn<T extends object> {
  key: keyof T
  label: string
  type?: ColumnType
  /**
   * Optional custom renderer — can return any ReactNode.
   * If provided, `type` is ignored for rendering.
   */
  render?: (value: T[keyof T], row: T) => ReactNode
}

// ── Props ──────────────────────────────────────────────────────────────────

interface FindingsTableProps<T extends object> {
  columns: TableColumn<T>[]
  rows: T[]
  emptyMessage?: string
}

// ── Component ──────────────────────────────────────────────────────────────

export default function FindingsTable<T extends object>({
  columns,
  rows,
  emptyMessage = 'No findings.',
}: FindingsTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div style={{ padding: '48px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '13px' }}>
        {emptyMessage}
      </div>
    )
  }

  return (
    <div style={{ overflow: 'auto', height: '100%' }}>
      <table className="bf-findings-table">
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={String(col.key)}>{col.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((col) => {
                const val = row[col.key]

                // Custom renderer takes priority
                if (col.render) {
                  return <td key={String(col.key)}>{col.render(val, row)}</td>
                }

                switch (col.type) {
                  case 'severity':
                    return (
                      <td key={String(col.key)}>
                        <SeverityBadge severity={String(val ?? '')} />
                      </td>
                    )
                  case 'cvss': {
                    const score = Number(val)
                    return (
                      <td key={String(col.key)}>
                        <span
                          className="bf-cvss-value"
                          style={{ color: getCvssColor(score) }}
                        >
                          {isNaN(score) ? '—' : score.toFixed(1)}
                        </span>
                      </td>
                    )
                  }
                  case 'mono':
                    return (
                      <td key={String(col.key)}>
                        <span className="bf-mono-cell">{String(val ?? '—')}</span>
                      </td>
                    )
                  case 'fix':
                    return (
                      <td key={String(col.key)} className="bf-fix-cell">
                        {String(val ?? '—')}
                      </td>
                    )
                  default:
                    return <td key={String(col.key)}>{String(val ?? '—')}</td>
                }
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
