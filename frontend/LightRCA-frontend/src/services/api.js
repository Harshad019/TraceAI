import { mockIncidents } from '../data/mockIncidents.js'
import { clearCsrfToken, getCsrfToken } from './authSessionToken.js'

const env = import.meta.env ?? {}
const useMockData = env.VITE_USE_MOCK_DATA !== 'false'
const baseUrl = env.VITE_API_BASE_URL || 'https://localhost:8000'
const configuredRefreshMs = Number(env.VITE_INCIDENT_REFRESH_MS || 30000)
export const isMockDataEnabled = useMockData
export const incidentRefreshMs = Number.isFinite(configuredRefreshMs) && configuredRefreshMs >= 5000
  ? configuredRefreshMs
  : 30000

export class ApiRequestError extends Error {
  constructor(message, status = null) {
    super(message)
    this.name = 'ApiRequestError'
    this.status = status
  }
}

export async function requestApi(path, { method = 'GET', body, csrf = true, notifyAuthExpiry = true } = {}) {
  const normalizedMethod = method.toUpperCase()
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (csrf && !['GET', 'HEAD', 'OPTIONS'].includes(normalizedMethod)) {
    const token = getCsrfToken()
    if (token) headers['X-CSRF-Token'] = token
  }
  let response
  try {
    response = await fetch(`${baseUrl}${path}`, {
      method: normalizedMethod,
      headers,
      credentials: 'include',
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    })
  } catch {
    throw new ApiRequestError(`Cannot complete a network request to the LightRCA API at ${baseUrl}. Check backend availability and CORS access for this dashboard origin.`)
  }
  const payload = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401) {
      clearCsrfToken()
      if (notifyAuthExpiry && typeof window !== 'undefined') window.dispatchEvent(new Event('lightrca:auth-expired'))
    }
    const detail = typeof payload?.detail === 'string' ? payload.detail : `Request failed (${response.status})`
    throw new ApiRequestError(detail, response.status)
  }
  return payload
}

function request(path) {
  return requestApi(path)
}

function post(path, body) {
  return requestApi(path, { method: 'POST', body })
}

export async function getIncidents() {
  return useMockData ? mockIncidents : request('/incidents')
}

export function getLiveIncidents() {
  return request('/incidents')
}

function uuidPath(incidentId, suffix = '') {
  const value = String(incidentId ?? '')
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) {
    throw new TypeError('A UUID incident ID is required.')
  }
  return `/incidents/${encodeURIComponent(value)}${suffix}`
}

export function getPersistedIncidents({ status = 'active', service, namespace, since, limit = 50, cursor } = {}) {
  const params = new URLSearchParams()
  if (status) params.set('status', status)
  if (service?.trim()) params.set('service', service.trim())
  if (namespace?.trim()) params.set('namespace', namespace.trim())
  if (since) params.set('since', since)
  if (limit !== undefined && limit !== null) params.set('limit', String(limit))
  if (cursor) params.set('cursor', cursor)
  const query = params.toString()
  return request(`/incident-history${query ? `?${query}` : ''}`)
}

export function getPersistedIncident(incidentId) {
  return request(uuidPath(incidentId))
}

export function getPersistedIncidentHistory(incidentId) {
  return request(uuidPath(incidentId, '/history'))
}

export function getPersistedIncidentEvidence(incidentId) {
  return request(uuidPath(incidentId, '/evidence'))
}

export function getPersistedIncidentFailureRuns(incidentId) {
  return request(uuidPath(incidentId, '/failure-injection-runs'))
}

export async function getIncident(id) {
  if (useMockData) {
    const incident = mockIncidents.find((item) => String(item.incident_id) === String(id))
    if (!incident) throw new Error(`Incident ${id} is no longer available.`)
    return incident
  }
  return request(`/incidents/${id}`)
}

export function getFailureInjectionReadiness() {
  return request('/failure-injection/readiness')
}

export function getFailureInjectionStatus() {
  return request('/failure-injection/status')
}

export function getFailureInjectionRunStatus(runId) {
  return request(`/failure-injection/status/${encodeURIComponent(runId)}`)
}

export function getFailureInjectionHistory() {
  return request('/failure-injection/history')
}

export function confirmFailureInjection(scenario, duration_seconds) {
  return post('/failure-injection/confirm', { scenario, duration_seconds })
}

export function startFailureInjection(scenario, duration_seconds, confirmation_token) {
  return post('/failure-injection/start', { scenario, duration_seconds, confirmation_token })
}
