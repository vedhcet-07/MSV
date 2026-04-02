// ── Severity / CVSS utilities ──────────────────────────────────────────────

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string

/**
 * Maps a CVSS numeric score to a CSS color token value.
 * CVSS v3 ranges: 9.0-10 Critical, 7.0-8.9 High, 4.0-6.9 Medium, 0.1-3.9 Low
 */
export function getCvssColor(score: number): string {
  if (score >= 9.0) return 'var(--sev-critical)'
  if (score >= 7.0) return 'var(--sev-high)'
  if (score >= 4.0) return 'var(--sev-medium)'
  return 'var(--sev-low)'
}

/**
 * Returns inline-style bg + color for a severity label.
 */
export function getSeverityStyle(sev: string): { bg: string; color: string; border: string } {
  const s = sev?.toUpperCase()
  switch (s) {
    case 'CRITICAL':
      return {
        bg: 'var(--sev-critical-bg)',
        color: 'var(--sev-critical)',
        border: 'rgba(239,68,68,0.13)',
      }
    case 'HIGH':
      return {
        bg: 'var(--sev-high-bg)',
        color: 'var(--sev-high)',
        border: 'rgba(249,115,22,0.13)',
      }
    case 'MEDIUM':
      return {
        bg: 'var(--sev-medium-bg)',
        color: 'var(--sev-medium)',
        border: 'rgba(234,179,8,0.13)',
      }
    case 'LOW':
    default:
      return {
        bg: 'var(--sev-low-bg)',
        color: 'var(--sev-low)',
        border: 'rgba(0,201,122,0.13)',
      }
  }
}

/**
 * Severity rank for sorting (lower = more severe).
 */
export function getSeverityRank(sev: string): number {
  switch (sev?.toUpperCase()) {
    case 'CRITICAL': return 0
    case 'HIGH':     return 1
    case 'MEDIUM':   return 2
    case 'LOW':      return 3
    default:         return 4
  }
}
