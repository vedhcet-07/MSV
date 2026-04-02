import { NavLink, useNavigate } from 'react-router-dom'
import {
  Shield,
  FileCode2,
  Server,
  Users,
  BarChart2,
  FileText,
  Settings,
  Sun,
  Moon,
  LogOut,
  ChevronRight,
  FolderSearch,
} from 'lucide-react'
import { useTheme } from '../context/ThemeContext'
import { useAuth } from '../context/AuthContext'

// ─── Nav items ────────────────────────────────────────────────────────────────

const SCANNER_ITEMS = [
  { icon: FileCode2,    label: 'Code Scan',       to: '/dashboard' },
  { icon: Server,       label: 'IaC Scan',        to: '/iac' },
  { icon: Users,        label: 'IAM Review',      to: '/iam' },
  { icon: FolderSearch, label: 'Full Repo Scan',  to: '/full-scan' },
]

const REPORT_ITEMS = [
  { icon: FileText,  label: 'Export',          to: '/report' },
  { icon: BarChart2, label: 'Security Graph',   to: '/graph' },
]

// ─── Sidebar ──────────────────────────────────────────────────────────────────

export default function Sidebar() {
  const { isDark, toggleTheme } = useTheme()
  const { user, signOut } = useAuth()
  const navigate = useNavigate()

  const handleSignOut = async () => {
    await signOut()
    navigate('/login', { replace: true })
  }

  return (
    <aside style={styles.sidebar(isDark)}>
      {/* ── Logo ── */}
      <div style={styles.logoWrap}>
        <div style={styles.logoIcon}>
          <Shield size={18} color="#000" strokeWidth={2.5} />
        </div>
        <span style={styles.logoText}>BF Cloud</span>
      </div>

      {/* ── Nav ── */}
      <nav style={styles.nav}>
        {/* Scanners section */}
        <p style={styles.sectionLabel}>Scanners</p>
        {SCANNER_ITEMS.map(({ icon: Icon, label, to }) => (
          <NavLink key={to} to={to} style={{ textDecoration: 'none' }}>
            {({ isActive }) => (
              <div style={styles.navItem(isActive)}>
                <Icon size={15} strokeWidth={2} style={{ flexShrink: 0 }} />
                <span style={styles.navLabel}>{label}</span>
                {isActive && (
                  <ChevronRight
                    size={12}
                    style={{ marginLeft: 'auto', opacity: 0.6 }}
                  />
                )}
              </div>
            )}
          </NavLink>
        ))}

        {/* Reports section */}
        <p style={{ ...styles.sectionLabel, marginTop: '20px' }}>Reports</p>
        {REPORT_ITEMS.map(({ icon: Icon, label, to }) => (
          <NavLink key={to} to={to} style={{ textDecoration: 'none' }}>
            {({ isActive }) => (
              <div style={styles.navItem(isActive)}>
                <Icon size={15} strokeWidth={2} style={{ flexShrink: 0 }} />
                <span style={styles.navLabel}>{label}</span>
                {isActive && (
                  <ChevronRight
                    size={12}
                    style={{ marginLeft: 'auto', opacity: 0.6 }}
                  />
                )}
              </div>
            )}
          </NavLink>
        ))}

        {/* Settings */}
        <p style={{ ...styles.sectionLabel, marginTop: '20px' }}>Preferences</p>
        <NavLink to="/settings" style={{ textDecoration: 'none' }}>
          {({ isActive }) => (
            <div style={styles.navItem(isActive)}>
              <Settings size={15} strokeWidth={2} style={{ flexShrink: 0 }} />
              <span style={styles.navLabel}>Settings</span>
              {isActive && (
                <ChevronRight
                  size={12}
                  style={{ marginLeft: 'auto', opacity: 0.6 }}
                />
              )}
            </div>
          )}
        </NavLink>
      </nav>

      {/* ── Footer ── */}
      <div style={styles.footer}>
        {/* User email */}
        {user?.email && (
          <div style={styles.userRow}>
            <div style={styles.userAvatar}>
              {user.email[0].toUpperCase()}
            </div>
            <span style={styles.userEmail} title={user.email}>
              {user.email.length > 20
                ? user.email.slice(0, 18) + '…'
                : user.email}
            </span>
          </div>
        )}

        {/* Theme toggle + Sign out */}
        <div style={styles.footerActions}>
          <button
            id="sidebar-theme-toggle"
            onClick={toggleTheme}
            style={styles.iconBtn}
            title={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {isDark ? <Sun size={15} /> : <Moon size={15} />}
          </button>
          <button
            id="sidebar-signout"
            onClick={handleSignOut}
            style={{ ...styles.iconBtn, ...styles.signOutBtn }}
            title="Sign out"
          >
            <LogOut size={15} />
            <span style={{ fontSize: '12.5px', fontWeight: 500 }}>Sign out</span>
          </button>
        </div>
      </div>
    </aside>
  )
}

// ─── Inline styles (reference CSS vars) ──────────────────────────────────────

const styles = {
  sidebar: (_isDark: boolean) =>
    ({
      width: 'var(--sidebar-width)',
      minWidth: 'var(--sidebar-width)',
      height: '100vh',
      background: 'var(--sidebar-bg)',
      borderRight: '1px solid var(--sidebar-border)',
      display: 'flex',
      flexDirection: 'column',
      padding: '18px 12px',
      gap: '4px',
      transition: 'background 0.25s ease, border-color 0.25s ease',
      overflow: 'hidden',
    } as React.CSSProperties),

  logoWrap: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    padding: '0 8px',
    marginBottom: '24px',
  } as React.CSSProperties,

  logoIcon: {
    width: '30px',
    height: '30px',
    borderRadius: '8px',
    background: 'var(--bf-green)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    flexShrink: 0,
    boxShadow: '0 2px 8px rgba(0,201,122,0.35)',
  } as React.CSSProperties,

  logoText: {
    fontSize: '15px',
    fontWeight: 700,
    color: 'var(--sidebar-text)',
    letterSpacing: '-0.01em',
    fontFamily: 'var(--font-ui)',
  } as React.CSSProperties,

  nav: {
    flex: 1,
    overflow: 'auto',
    display: 'flex',
    flexDirection: 'column',
    gap: '2px',
  } as React.CSSProperties,

  sectionLabel: {
    fontSize: '10.5px',
    fontWeight: 600,
    letterSpacing: '0.08em',
    textTransform: 'uppercase',
    color: 'var(--sidebar-section)',
    padding: '0 8px',
    marginBottom: '4px',
    marginTop: '4px',
    fontFamily: 'var(--font-ui)',
  } as React.CSSProperties,

  navItem: (isActive: boolean) =>
    ({
      display: 'flex',
      alignItems: 'center',
      gap: '9px',
      padding: '8px 10px',
      borderRadius: '8px',
      cursor: 'pointer',
      transition: 'background 0.12s ease, color 0.12s ease',
      background: isActive ? 'var(--sidebar-active-bg)' : 'transparent',
      color: isActive ? 'var(--bf-green)' : 'var(--sidebar-text)',
      fontFamily: 'var(--font-ui)',
      fontSize: '13.5px',
      fontWeight: isActive ? 600 : 400,
      userSelect: 'none',
      // hover handled via CSS class approach — we use onMouseEnter/Leave trick
    } as React.CSSProperties),

  navLabel: {
    flex: 1,
    fontSize: '13.5px',
    whiteSpace: 'nowrap',
    overflow: 'hidden',
    textOverflow: 'ellipsis',
  } as React.CSSProperties,

  footer: {
    marginTop: 'auto',
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
    paddingTop: '12px',
    borderTop: '1px solid var(--sidebar-border)',
  } as React.CSSProperties,

  userRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
    padding: '0 4px',
  } as React.CSSProperties,

  userAvatar: {
    width: '26px',
    height: '26px',
    borderRadius: '50%',
    background: 'var(--bf-green-dim)',
    border: '1px solid var(--bf-green-border)',
    color: 'var(--bf-green)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    fontSize: '11px',
    fontWeight: 700,
    flexShrink: 0,
    fontFamily: 'var(--font-ui)',
  } as React.CSSProperties,

  userEmail: {
    fontSize: '12px',
    color: 'var(--sidebar-muted)',
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
    fontFamily: 'var(--font-ui)',
  } as React.CSSProperties,

  footerActions: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
  } as React.CSSProperties,

  iconBtn: {
    background: 'transparent',
    border: '1px solid var(--sidebar-border)',
    borderRadius: '7px',
    color: 'var(--sidebar-muted)',
    cursor: 'pointer',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    padding: '6px 8px',
    transition: 'background 0.12s ease, color 0.12s ease, border-color 0.12s ease',
    fontFamily: 'var(--font-ui)',
  } as React.CSSProperties,

  signOutBtn: {
    flex: 1,
    gap: '6px',
    justifyContent: 'flex-start',
    paddingLeft: '10px',
  } as React.CSSProperties,
}
