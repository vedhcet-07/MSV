import React from 'react'
import Sidebar from './Sidebar'

interface DashboardLayoutProps {
  children: React.ReactNode
}

export default function DashboardLayout({ children }: DashboardLayoutProps) {
  return (
    <div className="bf-dashboard-shell">
      <Sidebar />
      <main className="bf-main-content">
        <div className="bf-page-wrapper">
          {children}
        </div>
      </main>
    </div>
  )
}
