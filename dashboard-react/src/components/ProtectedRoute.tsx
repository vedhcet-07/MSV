import { Navigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

interface Props {
    children: React.ReactNode
}

/**
 * Wraps any route that requires authentication.
 * Shows nothing while loading (avoids flash-of-redirect).
 * Redirects unauthenticated users to /login.
 */
export default function ProtectedRoute({ children }: Props) {
    const { session, loading } = useAuth()

    if (loading) {
        return (
            <div className="bf-loader">
                <div className="bf-spinner" />
            </div>
        )
    }

    if (!session) {
        return <Navigate to="/login" replace />
    }

    return <>{children}</>
}
