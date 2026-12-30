import { AlertCircle, CheckCircle2, Eye, EyeOff, Shield } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { ConnectionStatus } from '../components/ui/ConnectionStatus'
import { useBackendHealth } from '../hooks/useBackendHealth'
import { AuthApiError, registerRequest } from '../services/authApi'

function getPasswordStrength(password: string): { score: number; label: string; colorClass: string } {
  let score = 0
  if (password.length >= 12) score += 1
  if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score += 1
  if (/\d/.test(password)) score += 1
  if (/[^A-Za-z0-9]/.test(password)) score += 1

  if (!password) return { score: 0, label: 'Empty', colorClass: 'bg-graphite-border' }
  if (score <= 1) return { score: 1, label: 'Weak', colorClass: 'bg-severity-critical' }
  if (score === 2) return { score: 2, label: 'Fair', colorClass: 'bg-severity-medium' }
  if (score === 3) return { score: 3, label: 'Good', colorClass: 'bg-severity-low' }
  return { score: 4, label: 'Strong', colorClass: 'bg-accent-emerald' }
}

export function RegisterPage() {
  const { state: backendState, health, refresh: refreshBackend } = useBackendHealth()

  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [invitationCode, setInvitationCode] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirm, setShowConfirm] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)
  const [successMessage, setSuccessMessage] = useState<string | null>(null)

  const strength = useMemo(() => getPasswordStrength(password), [password])

  const validationError = useMemo(() => {
    if (confirmPassword && password !== confirmPassword) {
      return 'Passwords do not match.'
    }
    return null
  }, [password, confirmPassword])

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setErrorMessage(null)
    setSuccessMessage(null)

    if (fullName.trim().length < 2) {
      setErrorMessage('Full name must be at least 2 characters.')
      return
    }
    if (invitationCode.trim().length < 6) {
      setErrorMessage('Organization invitation code must be at least 6 characters.')
      return
    }
    if (password !== confirmPassword) {
      setErrorMessage('Passwords do not match.')
      return
    }
    if (strength.score < 4) {
      setErrorMessage(
        'Password must be at least 12 characters and include uppercase, lowercase, a number, and a special character.',
      )
      return
    }

    setSubmitting(true)
    try {
      const result = await registerRequest({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        confirm_password: confirmPassword,
        invitation_code: invitationCode.trim(),
      })
      setSuccessMessage(`${result.message} Assigned default role: ${result.default_role}.`)
      setPassword('')
      setConfirmPassword('')
      setInvitationCode('')
    } catch (err) {
      if (err instanceof AuthApiError) {
        setErrorMessage(err.message)
      } else {
        setErrorMessage('Unable to complete registration. Verify the backend API is running.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen w-full flex-col items-center justify-center bg-graphite-bg px-4 py-10">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-accent-emeraldSoft">
            <Shield className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="mt-4 text-2xl font-bold tracking-tight text-txt-primary">
            Create RK-ARES Account
          </h1>
          <p className="mt-1 text-xs uppercase tracking-widest text-txt-muted">
            Invitation-Based Tenant Onboarding
          </p>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="soc-panel space-y-4 p-6">
          <div>
            <h2 className="text-base font-semibold text-txt-primary">Register</h2>
            <p className="mt-0.5 text-xs text-txt-secondary">
              Enter your single-use organization invitation code. New accounts receive a least-privilege read-only role.
            </p>
          </div>

          {successMessage && (
            <div
              role="status"
              className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200"
            >
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{successMessage}</span>
            </div>
          )}

          {(errorMessage || validationError) && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{errorMessage || validationError}</span>
            </div>
          )}

          <div className="space-y-1.5">
            <label htmlFor="reg-name" className="block text-xs font-medium text-txt-secondary">
              Full name
            </label>
            <input
              id="reg-name"
              type="text"
              required
              minLength={2}
              autoComplete="name"
              value={fullName}
              onChange={(event) => setFullName(event.target.value)}
              placeholder="A. Nair"
              className="h-10 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-sm text-txt-primary placeholder:text-txt-muted focus:border-accent-emerald focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="reg-email" className="block text-xs font-medium text-txt-secondary">
              Email address
            </label>
            <input
              id="reg-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="new.analyst@alpha.example.com"
              className="h-10 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 text-sm text-txt-primary placeholder:text-txt-muted focus:border-accent-emerald focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="reg-invite" className="block text-xs font-medium text-txt-secondary">
              Organization invitation code
            </label>
            <input
              id="reg-invite"
              type="text"
              required
              minLength={6}
              value={invitationCode}
              onChange={(event) => setInvitationCode(event.target.value)}
              placeholder="RKA-..."
              className="h-10 w-full rounded-lg border border-graphite-border bg-graphite-sidebar px-3 font-mono text-sm text-txt-primary placeholder:text-txt-muted focus:border-accent-emerald focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="reg-password" className="block text-xs font-medium text-txt-secondary">
              Password
            </label>
            <div className="relative">
              <input
                id="reg-password"
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete="new-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Min 12 chars, upper/lower/number/symbol"
                className="h-10 w-full rounded-lg border border-graphite-border bg-graphite-sidebar pl-3 pr-10 text-sm text-txt-primary placeholder:text-txt-muted focus:border-accent-emerald focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-txt-muted hover:text-txt-primary"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
            <div className="flex items-center gap-2 pt-1">
              <div className="grid flex-1 grid-cols-4 gap-1">
                {[1, 2, 3, 4].map((step) => (
                  <span
                    key={step}
                    className={`h-1.5 rounded-full transition-colors ${
                      strength.score >= step ? strength.colorClass : 'bg-graphite-elevated'
                    }`}
                  />
                ))}
              </div>
              <span className="text-[11px] text-txt-muted">{strength.label}</span>
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="reg-confirm" className="block text-xs font-medium text-txt-secondary">
              Confirm password
            </label>
            <div className="relative">
              <input
                id="reg-confirm"
                type={showConfirm ? 'text' : 'password'}
                required
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                placeholder="Re-enter your password"
                className="h-10 w-full rounded-lg border border-graphite-border bg-graphite-sidebar pl-3 pr-10 text-sm text-txt-primary placeholder:text-txt-muted focus:border-accent-emerald focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              />
              <button
                type="button"
                onClick={() => setShowConfirm((prev) => !prev)}
                aria-label={showConfirm ? 'Hide confirm password' : 'Show confirm password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-txt-muted hover:text-txt-primary"
              >
                {showConfirm ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting || Boolean(validationError)}
            className="h-10 w-full rounded-lg bg-accent-emerald text-sm font-medium text-graphite-bg transition hover:bg-accent-emeraldHover disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? 'Creating account…' : 'Create account'}
          </button>

          <p className="text-center text-xs text-txt-secondary">
            Already have an account?{' '}
            <Link to="/login" className="font-medium text-accent-emeraldSoft hover:underline">
              Sign in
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
