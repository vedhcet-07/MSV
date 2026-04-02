import { useState, type FormEvent } from 'react'
import { useNavigate, Link } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

export default function SignupPage() {
    const { signUp } = useAuth()
    const navigate = useNavigate()

    const [email, setEmail] = useState('')
    const [password, setPassword] = useState('')
    const [confirm, setConfirm] = useState('')
    const [error, setError] = useState<string | null>(null)
    const [success, setSuccess] = useState(false)
    const [loading, setLoading] = useState(false)

    async function handleSubmit(e: FormEvent) {
        e.preventDefault()
        setError(null)

        if (password.length < 8) {
            setError('Password must be at least 8 characters.')
            return
        }
        if (password !== confirm) {
            setError('Passwords do not match.')
            return
        }

        setLoading(true)
        const err = await signUp(email, password)
        setLoading(false)

        if (err) {
            setError(err)
        } else {
            // Supabase sends a confirmation email by default.
            // If email confirmation is disabled, the session is set immediately.
            setSuccess(true)
            setTimeout(() => navigate('/dashboard', { replace: true }), 1500)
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
                    <h2>Create account</h2>

                    {error && <div className="auth-error" role="alert">{error}</div>}

                    {success && (
                        <div className="auth-success" role="status">
                            Account created! Taking you to the dashboard…
                        </div>
                    )}

                    <label className="auth-label">
                        Email
                        <input
                            id="signup-email"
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
                            id="signup-password"
                            type="password"
                            className="auth-input"
                            value={password}
                            onChange={e => setPassword(e.target.value)}
                            placeholder="Min. 8 characters"
                            autoComplete="new-password"
                            required
                        />
                    </label>

                    <label className="auth-label">
                        Confirm password
                        <input
                            id="signup-confirm"
                            type="password"
                            className="auth-input"
                            value={confirm}
                            onChange={e => setConfirm(e.target.value)}
                            placeholder="Repeat password"
                            autoComplete="new-password"
                            required
                        />
                    </label>

                    <button
                        id="signup-submit"
                        type="submit"
                        className="auth-btn"
                        disabled={loading || success}
                    >
                        {loading ? 'Creating account…' : 'Create account'}
                    </button>

                    <p className="auth-footer">
                        Already have an account?{' '}
                        <Link to="/login" className="auth-link">Sign in</Link>
                    </p>
                </form>
            </div>
        </div>
    )
}
