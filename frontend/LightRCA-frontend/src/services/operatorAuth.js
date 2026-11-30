import { clearCsrfToken, setCsrfToken } from './authSessionToken.js'
import { ApiRequestError, requestApi } from './api.js'

const env = import.meta.env ?? {}
const allowedLoopbackHosts = new Set(['localhost'])
const allowedPageOrigins = new Set(['https://localhost:5173'])

export const operatorAuthEnabled = env.VITE_OPERATOR_AUTH_ENABLED === 'true'

export function getOperatorAuthTransportState({
  enabled = operatorAuthEnabled,
  pageProtocol = globalThis.window?.location?.protocol,
  pageHostname = globalThis.window?.location?.hostname,
  pageOrigin = globalThis.window?.location?.origin,
  apiBaseUrl = env.VITE_API_BASE_URL || 'https://localhost:8000',
} = {}) {
  if (!enabled) return { ready: false, status: 'disabled', message: 'Operator sign-in is disabled in this frontend build.' }
  if (!pageProtocol || pageProtocol !== 'https:') {
    return { ready: false, status: 'not-ready', message: 'Operator sign-in requires this dashboard to be opened over trusted HTTPS.' }
  }
  if (!allowedPageOrigins.has(pageOrigin)) {
    return { ready: false, status: 'not-ready', message: 'The dashboard origin is not on the backend’s exact HTTPS localhost allowlist.' }
  }
  let apiUrl
  try {
    apiUrl = new URL(apiBaseUrl, `${pageProtocol}//${pageHostname || 'localhost'}`)
  } catch {
    return { ready: false, status: 'not-ready', message: 'The configured API URL is invalid; authentication is disabled.' }
  }
  if (apiUrl.username || apiUrl.password || apiUrl.search || apiUrl.hash) {
    return { ready: false, status: 'not-ready', message: 'The API URL must not contain credentials, a query, or a fragment.' }
  }
  if (apiUrl.protocol !== 'https:') {
    return { ready: false, status: 'not-ready', message: 'The LightRCA API must also use HTTPS. No credentials were sent.' }
  }
  if (!allowedLoopbackHosts.has(String(pageHostname).toLowerCase())
      || !allowedLoopbackHosts.has(apiUrl.hostname.toLowerCase())
      || String(pageHostname).toLowerCase() !== apiUrl.hostname.toLowerCase()) {
    return { ready: false, status: 'not-ready', message: 'Operator sign-in is restricted to the same localhost or 127.0.0.1 host for the dashboard and API.' }
  }
  return { ready: true, status: 'ready', message: '' }
}

function requireSecureTransport() {
  const transport = getOperatorAuthTransportState()
  if (!transport.ready) {
    throw new ApiRequestError(`${transport.message || 'Secure operator transport is not ready.'} No credentials were sent.`)
  }
}

function publicSession(payload) {
  if (!payload || payload.authenticated !== true || typeof payload.csrf_token !== 'string'
      || !Array.isArray(payload.permissions)) {
    clearCsrfToken()
    throw new ApiRequestError('The authentication response did not match the expected session contract.')
  }
  setCsrfToken(payload.csrf_token)
  return {
    authenticated: true,
    operator_id: payload.operator_id,
    permissions: payload.permissions,
    idle_expires_at: payload.idle_expires_at,
    absolute_expires_at: payload.absolute_expires_at,
  }
}

export async function loginOperator(password) {
  requireSecureTransport()
  clearCsrfToken()
  if (typeof password !== 'string' || !password) throw new ApiRequestError('Enter the operator password.')
  const result = await requestApi('/auth/login', {
    method: 'POST', body: { password }, csrf: false, notifyAuthExpiry: false,
  })
  return publicSession(result)
}

export async function getOperatorSession() {
  requireSecureTransport()
  const result = await requestApi('/auth/session')
  if (result?.authenticated !== true) {
    clearCsrfToken()
    return { authenticated: false }
  }
  return publicSession(result)
}

export async function logoutOperator() {
  requireSecureTransport()
  try {
    await requestApi('/auth/logout', { method: 'POST', body: {} })
  } finally {
    clearCsrfToken()
  }
}

export function operatorAuthErrorMessage(error, action = 'session') {
  if (error?.status === 401) {
    return action === 'login'
      ? 'The operator password was not accepted.'
      : 'Your session has expired or is no longer valid. Sign in again.'
  }
  if (error?.status === 403) return 'The backend denied this request. Check the operator permission and exact HTTPS origin.'
  if (error?.status === 429) return 'Too many login attempts. Wait before trying again.'
  if (error?.status === 503) return 'Operator authentication is unavailable or misconfigured. Check the backend auth and session-storage status.'
  return error?.message || 'The operator authentication request failed.'
}

export function createOperatorAuthController({
  enabled = operatorAuthEnabled,
  transport = getOperatorAuthTransportState(),
  getSession = null,
  login = null,
  logout = null,
} = {}) {
  const readSession = getSession || getOperatorSession
  const startSession = login || loginOperator
  const endSession = logout || logoutOperator
  let state = !enabled
    ? { status: 'disabled', session: null, error: '' }
    : !transport.ready
      ? { status: 'not-ready', session: null, error: transport.message }
      : { status: 'checking', session: null, error: '' }
  let generation = 0
  let initialization = null
  const listeners = new Set()

  const publish = (next) => {
    state = next
    for (const listener of listeners) listener(state)
  }

  return {
    getState: () => state,
    subscribe(listener) {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    initialize() {
      if (!enabled || !transport.ready) return Promise.resolve(state)
      if (initialization) return initialization
      const requestGeneration = ++generation
      publish({ status: 'checking', session: null, error: '' })
      initialization = Promise.resolve().then(readSession).then((session) => {
        if (requestGeneration === generation) {
          publish(session?.authenticated
            ? { status: 'authenticated', session, error: '' }
            : { status: 'unauthenticated', session: null, error: '' })
        }
        return state
      }).catch((error) => {
        if (requestGeneration === generation) {
          publish({ status: 'unavailable', session: null, error: operatorAuthErrorMessage(error) })
        }
        return state
      }).finally(() => { initialization = null })
      return initialization
    },
    async signIn(password) {
      if (!enabled || !transport.ready) return state
      const requestGeneration = ++generation
      publish({ status: 'authenticating', session: null, error: '' })
      try {
        const session = await startSession(password)
        if (requestGeneration === generation) publish({ status: 'authenticated', session, error: '' })
      } catch (error) {
        if (requestGeneration === generation) {
          publish({ status: 'unauthenticated', session: null, error: operatorAuthErrorMessage(error, 'login') })
        }
      }
      return state
    },
    async signOut() {
      if (state.status !== 'authenticated') {
        clearCsrfToken()
        return state
      }
      const requestGeneration = ++generation
      const session = state.session
      publish({ status: 'logging-out', session, error: '' })
      let errorMessage = ''
      try {
        await endSession()
      } catch (error) {
        if (error?.status !== 401) errorMessage = operatorAuthErrorMessage(error)
      } finally {
        clearCsrfToken()
        if (requestGeneration === generation) publish({ status: 'unauthenticated', session: null, error: errorMessage })
      }
      return state
    },
    expireSession() {
      if (!enabled) return state
      generation += 1
      clearCsrfToken()
      publish({ status: 'unauthenticated', session: null, error: 'Your session expired or was revoked. Sign in again.' })
    },
  }
}
