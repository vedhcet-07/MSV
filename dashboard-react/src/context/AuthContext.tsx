import React, {
    createContext,
    useContext,
    useEffect,
    useState,
    useCallback,
} from 'react'
import type { Session, User } from '@supabase/supabase-js'
import { supabase } from '../lib/supabase'

// ─── Types ────────────────────────────────────────────────────────────────────

interface AuthContextValue {
    session: Session | null
    user: User | null
    loading: boolean
    signIn: (email: string, password: string) => Promise<string | null>
    signUp: (email: string, password: string) => Promise<string | null>
    signOut: () => Promise<void>
    /** Access token for attaching to API requests */
    accessToken: string | null
}

// ─── Context ──────────────────────────────────────────────────────────────────

const AuthContext = createContext<AuthContextValue | null>(null)

// ─── Provider ─────────────────────────────────────────────────────────────────

export function AuthProvider({ children }: { children: React.ReactNode }) {
    const [session, setSession] = useState<Session | null>(null)
    const [user, setUser] = useState<User | null>(null)
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        // Restore existing session on page load
        supabase.auth.getSession().then(({ data }) => {
            setSession(data.session)
            setUser(data.session?.user ?? null)
            setLoading(false)
        })

        // Subscribe to auth state changes (login, logout, token refresh)
        const { data: listener } = supabase.auth.onAuthStateChange(
            (_event, newSession) => {
                setSession(newSession)
                setUser(newSession?.user ?? null)
            }
        )

        return () => listener.subscription.unsubscribe()
    }, [])

    // ── Sign in ────────────────────────────────────────────────────────────────

    const signIn = useCallback(
        async (email: string, password: string): Promise<string | null> => {
            const { error } = await supabase.auth.signInWithPassword({ email, password })
            return error ? error.message : null
        },
        []
    )

    // ── Sign up ────────────────────────────────────────────────────────────────

    const signUp = useCallback(
        async (email: string, password: string): Promise<string | null> => {
            const { error } = await supabase.auth.signUp({ email, password })
            return error ? error.message : null
        },
        []
    )

    // ── Sign out ───────────────────────────────────────────────────────────────

    const signOut = useCallback(async () => {
        await supabase.auth.signOut()
    }, [])

    const value: AuthContextValue = {
        session,
        user,
        loading,
        signIn,
        signUp,
        signOut,
        accessToken: session?.access_token ?? null,
    }

    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

// ─── Hook ─────────────────────────────────────────────────────────────────────

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
    const ctx = useContext(AuthContext)
    if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>')
    return ctx
}
