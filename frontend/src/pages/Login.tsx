import { useState, type SubmitEvent } from 'react'

import { ApiError } from '../api/client'
import { useSession } from '../auth/session'
import { Logo } from '../components/ui'

export function Login() {
  const { login } = useSession()
  const [tenant, setTenant] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: SubmitEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login({ tenant: tenant.trim(), email: email.trim(), password, totp: totp.trim() })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Cannot reach Bastion. Try again.')
      setTotp('')
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  return (
    <main className="login">
      <form className="login-panel" onSubmit={(e) => { void submit(e) }} aria-labelledby="login-title">
        <div className="login-brand">
          <Logo size={34} />
          <div>
            <h1 id="login-title">Bastion</h1>
            <p className="muted">Security operations console</p>
          </div>
        </div>
        <p className="login-lead">Sign in with your password and authenticator code.</p>
        <label className="field">
          <span>Organisation</span>
          <input
            name="tenant"
            value={tenant}
            onChange={(e) => { setTenant(e.target.value) }}
            autoComplete="organization"
            required
            maxLength={64}
          />
        </label>
        <label className="field">
          <span>E-mail</span>
          <input
            name="email"
            type="email"
            value={email}
            onChange={(e) => { setEmail(e.target.value) }}
            autoComplete="username"
            required
            maxLength={320}
          />
        </label>
        <label className="field">
          <span>Password</span>
          <input
            name="password"
            type="password"
            value={password}
            onChange={(e) => { setPassword(e.target.value) }}
            autoComplete="current-password"
            required
            maxLength={1024}
          />
        </label>
        <label className="field">
          <span>Authenticator code</span>
          <input
            name="totp"
            value={totp}
            onChange={(e) => { setTotp(e.target.value.replace(/\D/g, '').slice(0, 6)) }}
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            required
          />
        </label>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        <button type="submit" className="btn primary block" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
        <p className="login-foot">Sign-ins are recorded in the audit log.</p>
      </form>
    </main>
  )
}
