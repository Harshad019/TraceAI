import { useState } from 'react'

export function OperatorSignIn({ status, error, onSignIn }) {
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)

  async function submit(event) {
    event.preventDefault()
    setSubmitting(true)
    try { await onSignIn(password) } finally {
      setPassword('')
      setSubmitting(false)
    }
  }

  return <main className="operator-auth-shell">
    <section className="panel operator-auth-card" aria-labelledby="operator-signin-title">
      <p className="eyebrow">LightRCA operator access</p>
      <h1 id="operator-signin-title">Sign in</h1>
      <p className="subtle">Authenticate to open the incident dashboard and permitted investigation pages.</p>
      {error && <p className="operator-auth-message" role="alert">{error}</p>}
      <form onSubmit={submit}>
        <label htmlFor="operator-password">Operator password</label>
        <input id="operator-password" type="password" autoComplete="current-password" value={password}
          onChange={(event) => setPassword(event.target.value)} required disabled={status === 'authenticating'} />
        <button className="action-button" type="submit" disabled={!password || submitting || status === 'authenticating'}>
          {submitting || status === 'authenticating' ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
      <p className="note">The browser keeps no password or session ID. The session cookie is HttpOnly; the CSRF token remains in memory only.</p>
    </section>
  </main>
}

export function OperatorAuthNotReady({ message, onRetry }) {
  return <main className="operator-auth-shell">
    <section className="panel operator-auth-card" aria-labelledby="operator-auth-not-ready-title">
      <p className="eyebrow">Secure sign-in unavailable</p>
      <h1 id="operator-auth-not-ready-title">HTTPS setup required</h1>
      <p className="operator-auth-message" role="alert">{message}</p>
      <p className="subtle">Authentication will not fall back to HTTP. No password has been sent. Set up a trusted development certificate for both the dashboard and API, then configure matching HTTPS loopback URLs.</p>
      {onRetry && <button className="action-button action-button--secondary" type="button" onClick={onRetry}>Check again</button>}
    </section>
  </main>
}

export function OperatorAuthUnavailable({ message, onRetry }) {
  return <main className="operator-auth-shell">
    <section className="panel operator-auth-card" aria-labelledby="operator-auth-unavailable-title">
      <p className="eyebrow">LightRCA operator access</p>
      <h1 id="operator-auth-unavailable-title">Authentication unavailable</h1>
      <p className="operator-auth-message" role="alert">{message}</p>
      <button className="action-button action-button--secondary" type="button" onClick={onRetry}>Retry session check</button>
    </section>
  </main>
}

export function OperatorAuthGate({ auth, children, onRetry }) {
  if (auth.status === 'disabled' || auth.status === 'authenticated' || auth.status === 'logging-out') return children
  if (auth.status === 'not-ready') return <OperatorAuthNotReady message={auth.error} onRetry={onRetry} />
  if (auth.status === 'checking') return <main className="operator-auth-shell"><p className="loading" role="status">Checking operator session…</p></main>
  if (auth.status === 'unavailable') return <OperatorAuthUnavailable message={auth.error} onRetry={onRetry} />
  return <OperatorSignIn status={auth.status} error={auth.error} onSignIn={auth.signIn} />
}
