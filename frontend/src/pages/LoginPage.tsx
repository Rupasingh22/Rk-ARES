import { AlertCircle, Shield } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom'
import { ConnectionStatus } from '../components/ui/ConnectionStatus'
import { useAuth } from '../features/auth/useAuth'
import { useBackendHealth } from '../hooks/useBackendHealth'
import { AuthApiError } from '../services/authApi'

export function LoginPage() {
  const { user, loading, login, sessionExpired, clearSessionExpired } = useAuth()
  const { state: backendState, health, refresh: refreshBackend } = useBackendHealth()
  const navigate = useNavigate()
  const location = useLocation()

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [tenantSlug, setTenantSlug] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const fromPath =
    (location.state as { from?: string } | null)?.from || '/overview'

  if (!loading && user) {
    return <Navigate to={fromPath} replace />
  }

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setErrorMessage(null)
    clearSessionExpired()
    setSubmitting(true)
    try {
      await login({
        email: email.trim(),
        password,
        tenant_slug: tenantSlug.trim() || undefined,
      })
      navigate(fromPath, { replace: true })
    } catch (err) {
      if (err instanceof AuthApiError) {
        setErrorMessage(err.message)
      } else {
        setErrorMessage('Unable to sign in. Verify the backend API is running.')
      }
    } finally {
      setSubmitting(false)
      setPassword('')
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-obsidian-950 px-4 py-10">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/35 bg-gradient-to-br from-blue-600/30 via-cyan-500/20 to-violet-600/30 text-accent-cyan">
            <Shield className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="mt-4 text-2xl font-bold tracking-tight text-slate-100">
            RK-ARES
          </h1>
          <p className="mt-1 text-xs uppercase tracking-widest text-slate-400">
            Cyber Defense &amp; Threat Intelligence Console
          </p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="soc-panel space-y-4 p-6">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Sign in</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Use your provisioned tenant account. Authentication uses secure HttpOnly cookies.
            </p>
          </div>

          {sessionExpired && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Your session has expired. Please sign in again.</span>
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-300">
              Email address
            </label>
            <input
              id="login-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="analyst@alpha.example.com"
              className="h-10 w-full rounded-lg border border-border-default bg-obsidian-900 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent-cyan/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="Enter your password"
              className="h-10 w-full rounded-lg border border-border-default bg-obsidian-900 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent-cyan/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="login-tenant" className="block text-xs font-medium text-slate-300">
              Tenant slug <span className="text-slate-500">(optional)</span>
            </label>
            <input
              id="login-tenant"
              type="text"
              value={tenantSlug}
              onChange={(event) => setTenantSlug(event.target.value)}
              placeholder="alpha-cyber"
              className="h-10 w-full rounded-lg border border-border-default bg-obsidian-900 px-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-accent-cyan/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="h-10 w-full rounded-lg bg-accent-emerald text-sm font-medium text-graphite-bg transition hover:bg-accent-emeraldHover disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>

          <p className="text-center text-xs text-txt-secondary">
            Don&apos;t have an account?{' '}
            <Link to="/register" className="font-medium text-accent-emeraldSoft hover:underline">
              Create account
            </Link>
          </p>
        </form>

        <div className="flex justify-center">
          <ConnectionStatus
            state={backendState}
            version={health?.version}
            onRefresh={refreshBackend}
          />
        </div>
      </div>
    </div>
  )
}
