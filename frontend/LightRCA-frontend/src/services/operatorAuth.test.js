import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const vite = await createServer({
  configFile: false, envDir: false, root: process.cwd(),
  define: { 'import.meta.env': JSON.stringify({ VITE_OPERATOR_AUTH_ENABLED: 'true', VITE_API_BASE_URL: 'https://localhost:8000' }) },
  server: { middlewareMode: true }, appType: 'custom',
})
const auth = await vite.ssrLoadModule('/src/services/operatorAuth.js')
const token = await vite.ssrLoadModule('/src/services/authSessionToken.js')
const api = await vite.ssrLoadModule('/src/services/api.js')
const screens = await vite.ssrLoadModule('/src/components/OperatorAuthScreens.jsx')
after(() => vite.close())

async function withSecureWindow(run) {
  return withGlobals({ window: { location: { protocol: 'https:', hostname: 'localhost', origin: 'https://localhost:5173' }, dispatchEvent() {} } }, run)
}

async function withGlobals(values, run) {
  const originals = new Map(Object.keys(values).map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]))
  for (const [key, value] of Object.entries(values)) Object.defineProperty(globalThis, key, { configurable: true, writable: true, value })
  try { await run() } finally {
    for (const [key, descriptor] of originals) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor)
      else delete globalThis[key]
    }
  }
}

async function withFetch(handler, run) {
  const original = globalThis.fetch
  globalThis.fetch = handler
  try { await run() } finally { globalThis.fetch = original; token.clearCsrfToken() }
}

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } })
}

test('auth transport refuses HTTP, mixed-content, and mismatched hosts; accepts exact HTTPS loopback', () => {
  const pageOrigin = 'https://localhost:5173'
  assert.equal(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'http:', pageHostname: 'localhost', pageOrigin, apiBaseUrl: 'http://localhost:8000' }).status, 'not-ready')
  assert.match(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'https:', pageHostname: 'localhost', pageOrigin, apiBaseUrl: 'http://localhost:8000' }).message, /API must also use HTTPS/)
  assert.equal(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'https:', pageHostname: 'localhost', pageOrigin, apiBaseUrl: 'https://127.0.0.1:8000' }).ready, false)
  assert.equal(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'https:', pageHostname: 'localhost', pageOrigin: 'https://localhost:4443', apiBaseUrl: 'https://localhost:8000' }).ready, false)
  assert.match(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'https:', pageHostname: 'localhost', pageOrigin, apiBaseUrl: 'https://user:secret@localhost:8000' }).message, /must not contain credentials/)
  assert.deepEqual(auth.getOperatorAuthTransportState({ enabled: true, pageProtocol: 'https:', pageHostname: 'localhost', pageOrigin, apiBaseUrl: 'https://localhost:8000' }), { ready: true, status: 'ready', message: '' })
  assert.equal(auth.getOperatorAuthTransportState({ enabled: false, pageProtocol: 'http:', pageHostname: 'localhost' }).status, 'disabled')
})

test('login uses credentialed HTTPS API contract, stores CSRF only in memory, and omits it from public session state', async () => {
  const payload = { authenticated: true, operator_id: 'local-operator', permissions: ['incident:read'], csrf_token: 'test-csrf-token-never-persisted', idle_expires_at: 'later', absolute_expires_at: 'later' }
  await withGlobals({
    localStorage: { setItem() { throw new Error('localStorage must not be used') } },
    sessionStorage: { setItem() { throw new Error('sessionStorage must not be used') } },
  }, () => withSecureWindow(() => withFetch(async (url, options) => {
    assert.equal(new URL(String(url)).pathname, '/auth/login')
    assert.equal(options.method, 'POST')
    assert.equal(options.credentials, 'include')
    assert.deepEqual(JSON.parse(options.body), { password: 'synthetic-test-password' })
    assert.equal(options.headers['X-CSRF-Token'], undefined)
    return jsonResponse(payload)
  }, async () => {
    const session = await auth.loginOperator('synthetic-test-password')
    assert.equal(session.authenticated, true)
    assert.equal(session.operator_id, 'local-operator')
    assert.equal('csrf_token' in session, false)
    assert.equal(token.getCsrfToken(), payload.csrf_token)
  })))
})

test('login failures preserve distinct 401, 403, and 503 classifications and clear CSRF state', async () => {
  for (const [status, expected] of [[401, /password was not accepted/], [403, /denied/], [503, /unavailable or misconfigured/]]) {
    await withSecureWindow(() => withFetch(async () => jsonResponse({ detail: 'safe backend response' }, status), async () => {
      token.setCsrfToken('old-token')
      await assert.rejects(auth.loginOperator('bad-password'), (error) => error.status === status)
      assert.equal(token.getCsrfToken(), null)
      assert.match(auth.operatorAuthErrorMessage({ status }, 'login'), expected)
    }))
  }
})

test('session initialization is deduplicated and resolves authenticated or unauthenticated states', async () => {
  let calls = 0
  const controller = auth.createOperatorAuthController({ enabled: true, transport: { ready: true }, getSession: async () => {
    calls += 1
    await new Promise((resolve) => setTimeout(resolve, 5))
    return { authenticated: true, operator_id: 'operator', permissions: ['incident:read'] }
  } })
  const first = controller.initialize()
  const second = controller.initialize()
  assert.equal(first, second)
  await first
  assert.equal(calls, 1)
  assert.equal(controller.getState().status, 'authenticated')

  const anonymous = auth.createOperatorAuthController({ enabled: true, transport: { ready: true }, getSession: async () => ({ authenticated: false }) })
  await anonymous.initialize()
  assert.equal(anonymous.getState().status, 'unauthenticated')
})

test('session endpoint sends cookies and receives CSRF token into memory', async () => {
  await withSecureWindow(() => withFetch(async (url, options) => {
    assert.equal(new URL(String(url)).pathname, '/auth/session')
    assert.equal(options.credentials, 'include')
    return jsonResponse({ authenticated: true, operator_id: 'local-operator', permissions: [], csrf_token: 'status-csrf-token' })
  }, async () => {
    const session = await auth.getOperatorSession()
    assert.equal(session.authenticated, true)
    assert.equal(token.getCsrfToken(), 'status-csrf-token')
  }))
})

test('logout sends the session CSRF header, uses credentials, and clears token on completion', async () => {
  token.setCsrfToken('logout-csrf-token')
  await withSecureWindow(() => withFetch(async (url, options) => {
    assert.equal(new URL(String(url)).pathname, '/auth/logout')
    assert.equal(options.method, 'POST')
    assert.equal(options.credentials, 'include')
    assert.equal(options.headers['X-CSRF-Token'], 'logout-csrf-token')
    return jsonResponse({ authenticated: false })
  }, async () => {
    await auth.logoutOperator()
    assert.equal(token.getCsrfToken(), null)
  }))
})

test('state-changing API requests attach CSRF and credentialed cookies', async () => {
  token.setCsrfToken('failure-injection-csrf')
  await withFetch(async (_url, options) => {
    assert.equal(options.credentials, 'include')
    assert.equal(options.headers['X-CSRF-Token'], 'failure-injection-csrf')
    return jsonResponse({ accepted: true })
  }, async () => {
    await api.startFailureInjection('ProductCatalog', 90, 'one-time-test-confirmation')
  })
})

test('401 clears in-memory CSRF and dispatches session-expired without retrying the request', async () => {
  const events = []
  await withGlobals({ window: { dispatchEvent: (event) => events.push(event.type) } }, () => withFetch(async (_url, options) => {
    assert.equal(options.credentials, 'include')
    return jsonResponse({ detail: 'session required' }, 401)
  }, async () => {
    token.setCsrfToken('expired-csrf')
    await assert.rejects(api.requestApi('/incidents'), (error) => error.status === 401)
    assert.equal(token.getCsrfToken(), null)
    assert.deepEqual(events, ['lightrca:auth-expired'])
  }))
})

test('controller handles sign-in, logout, session expiry, and authentication storage failure', async () => {
  let tokenPresent = false
  const controller = auth.createOperatorAuthController({
    enabled: true, transport: { ready: true },
    getSession: async () => ({ authenticated: false }),
    login: async () => { tokenPresent = true; return { authenticated: true, operator_id: 'operator', permissions: ['incident:read'] } },
    logout: async () => { tokenPresent = false },
  })
  await controller.initialize()
  await controller.signIn('synthetic-password')
  assert.equal(controller.getState().status, 'authenticated')
  await controller.signOut()
  assert.equal(controller.getState().status, 'unauthenticated')
  assert.equal(tokenPresent, false)
  await controller.signIn('synthetic-password')
  token.setCsrfToken('expired-token')
  controller.expireSession()
  assert.equal(controller.getState().status, 'unauthenticated')
  assert.equal(token.getCsrfToken(), null)
  assert.match(controller.getState().error, /expired or was revoked/)

  const unavailable = auth.createOperatorAuthController({ enabled: true, transport: { ready: true }, getSession: async () => { throw new api.ApiRequestError('offline', 503) } })
  await unavailable.initialize()
  assert.equal(unavailable.getState().status, 'unavailable')
  assert.match(unavailable.getState().error, /unavailable or misconfigured/)
})

test('not-ready and login screens clearly communicate safe states without exposing a password', async () => {
  const notReady = renderToStaticMarkup(React.createElement(screens.OperatorAuthNotReady, {
    message: 'The LightRCA API must also use HTTPS. No credentials were sent.',
  }))
  assert.match(notReady, /HTTPS setup required/)
  assert.match(notReady, /No credentials were sent/)

  const login = renderToStaticMarkup(React.createElement(screens.OperatorSignIn, {
    status: 'unauthenticated', error: 'Your session has expired.', onSignIn: () => {},
  }))
  assert.match(login, /type="password"/)
  assert.match(login, /Your session has expired/)
  assert.match(login, /HttpOnly/)
  assert.doesNotMatch(login, /synthetic-password/)
})

test('application auth gate shows login when anonymous and protected content only when authenticated or disabled', () => {
  const anonymous = renderToStaticMarkup(React.createElement(screens.OperatorAuthGate, {
    auth: { status: 'unauthenticated', error: 'Session expired. Sign in again.', signIn: () => {} },
  }, React.createElement('div', null, 'Protected dashboard')))
  assert.match(anonymous, /Sign in/)
  assert.match(anonymous, /Session expired/)
  assert.doesNotMatch(anonymous, /Protected dashboard/)

  for (const status of ['authenticated', 'disabled']) {
    const app = renderToStaticMarkup(React.createElement(screens.OperatorAuthGate, {
      auth: { status },
    }, React.createElement('div', null, 'Protected dashboard')))
    assert.match(app, /Protected dashboard/)
  }
})

test('authentication service refuses to send a password over an unready transport', async () => {
  await withFetch(async () => { throw new Error('fetch must not be called') }, async () => {
    await assert.rejects(auth.loginOperator('must-not-be-sent'), /requires this dashboard to be opened over trusted HTTPS.*No credentials were sent/)
  })
})
