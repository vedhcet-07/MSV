import { useState, type FormEvent } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

export default function LoginPage() {
    const { signIn } = useAuth()
    const navigate = useNavigate()

    const [email, setEmail] = useState('')
    const [password, setPassword] = useState('')
    const [error, setError] = useState<string | null>(null)
    const [loading, setLoading] = useState(false)

    async function handleSubmit(e: FormEvent) {
        e.preventDefault()
        setError(null)
        setLoading(true)
        const err = await signIn(email, password)
        setLoading(false)
        if (err) {
            setError(err)
        } else {
            navigate('/dashboard', { replace: true })
        }
    }

    return (
        <div className="auth-page">
            <div className="auth-card">
                <div className="auth-logo">
                    <span className="auth-logo-icon">🔒</span>
                    <h1>ButterFence Cloud</h1>
                    <p>AWS-first security review agent</p>
                </div>

                <form className="auth-form" onSubmit={handleSubmit} noValidate>
                    <h2>Sign in</h2>

                    {error && <div className="auth-error" role="alert">{error}</div>}

                    <label className="auth-label">
                        Email
                        <input
                            id="login-email"
                            type="email"
                            className="auth-input"
                            value={email}
                            onChange={e => setEmail(e.target.value)}
                            placeholder="you@example.com"
                            autoComplete="email"
                            required
                            autoFocus
                        />
                    </label>

                    <label className="auth-label">
                        Password
                        <input
                            id="login-password"
                            type="password"
                            className="auth-input"
                            value={password}
                            onChange={e => setPassword(e.target.value)}
                            placeholder="••••••••"
                            autoComplete="current-password"
                            required
                        />
                    </label>

                    <button
                        id="login-submit"
                        type="submit"
                        className="auth-btn"
                        disabled={loading}
                    >
                        {loading ? 'Signing in…' : 'Sign in'}
                    </button>

                    <p className="auth-footer">
                        Don't have an account?{' '}
                        <Link to="/signup" className="auth-link">Create one</Link>
                    </p>
                </form>
            </div>
        </div>
    )
}
