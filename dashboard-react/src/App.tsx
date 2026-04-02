import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { AuthProvider } from './context/AuthContext'
import { ThemeProvider } from './context/ThemeContext'
import ProtectedRoute from './components/ProtectedRoute'
import DashboardLayout from './components/DashboardLayout'
import LoginPage from './pages/LoginPage'
import SignupPage from './pages/SignupPage'

// Lazy-loaded dashboard pages (code-split for faster initial load)
import { lazy, Suspense } from 'react'

const OverviewPage = lazy(() => import('./pages/OverviewPage'))
const IacScanPage = lazy(() => import('./pages/IacScanPage'))
const IamReviewPage = lazy(() => import('./pages/IamReviewPage'))
const SecurityGraphPage = lazy(() => import('./pages/SecurityGraphPage'))
const ReportPage = lazy(() => import('./pages/ReportPage'))
const SettingsPage = lazy(() => import('./pages/SettingsPage'))
const FullScanPage = lazy(() => import('./pages/FullScanPage'))

function PageLoader() {
  return (
    <div className="bf-loader">
      <div className="bf-spinner" />
    </div>
  )
}

export default function App() {
  return (
    <BrowserRouter>
      <ThemeProvider>
        <AuthProvider>
          <Routes>
            {/* Public routes */}
            <Route path="/login" element={<LoginPage />} />
            <Route path="/signup" element={<SignupPage />} />

            {/* Root: redirect based on auth (ProtectedRoute handles the check) */}
            <Route path="/" element={<Navigate to="/dashboard" replace />} />

            {/* Protected dashboard routes — all wrapped in DashboardLayout */}
            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <OverviewPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/iac"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <IacScanPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/iam"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <IamReviewPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/graph"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <SecurityGraphPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/report"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <ReportPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <SettingsPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />

            {/* Catch-all */}
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
            <Route
              path="/full-scan"
              element={
                <ProtectedRoute>
                  <DashboardLayout>
                    <Suspense fallback={<PageLoader />}>
                      <FullScanPage />
                    </Suspense>
                  </DashboardLayout>
                </ProtectedRoute>
              }
            />
          </Routes>
        </AuthProvider>
      </ThemeProvider>
    </BrowserRouter>
  )
}
