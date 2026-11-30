import { useCallback, useEffect, useRef, useState } from 'react'
import IncidentList from './components/IncidentList'
import FailureInjectionCenter from './components/FailureInjectionCenter'
import IncidentHistory from './components/IncidentHistory'
import Investigation from './components/Investigation'
import { OperatorAuthGate } from './components/OperatorAuthScreens'
import useOperatorAuth from './hooks/useOperatorAuth'
import { getIncidents, incidentRefreshMs, isMockDataEnabled } from './services/api'
import { findIncident, isLatestRefresh, reconcileIncidentRefresh } from './services/incidentSelection'

function DashboardApp({ auth }) {
  const [incidents, setIncidents] = useState([])
  const [selected, setSelected] = useState(null)
  const [view, setView] = useState('overview')
  const [loading, setLoading] = useState(true)
  const [selectionLoading, setSelectionLoading] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [refreshError, setRefreshError] = useState('')
  const [selectionError, setSelectionError] = useState('')
  const [retryToken, setRetryToken] = useState(0)
  const [page, setPage] = useState('dashboard')
  const selectedIdRef = useRef(null)
  const refreshRequestRef = useRef(0)
  const hasLoadedRef = useRef(false)
  const canReadIncidents = !auth || auth.session?.permissions?.includes('incident:read')

  useEffect(() => {
    let disposed = false
    let inFlight = false

    if (!canReadIncidents) {
      setError('Your operator session does not include permission to read incidents.')
      setLoading(false)
      return () => { disposed = true }
    }

    async function refresh() {
      if (inFlight) return
      inFlight = true
      const requestId = ++refreshRequestRef.current
      if (hasLoadedRef.current) setRefreshing(true)

      try {
        const data = await getIncidents()
        if (disposed || !isLatestRefresh(requestId, refreshRequestRef.current)) return
        if (!Array.isArray(data)) throw new Error('Incident response was not a list.')
        setIncidents(data)

        const selection = reconcileIncidentRefresh(data, selectedIdRef.current)
        selectedIdRef.current = selection.selectedId
        setSelected(selection.selected)
        setSelectionLoading(false)
        setSelectionError(selection.message)

        hasLoadedRef.current = true
        setError('')
        setRefreshError('')
      } catch (err) {
        if (!disposed && isLatestRefresh(requestId, refreshRequestRef.current)) {
          const message = err?.message || 'Unknown request error'
          if (hasLoadedRef.current) setRefreshError(message)
          else setError(message)
        }
      } finally {
        inFlight = false
        if (!disposed && isLatestRefresh(requestId, refreshRequestRef.current)) {
          setLoading(false)
          setRefreshing(false)
        }
      }
    }

    refresh()
    const timer = isMockDataEnabled
      ? null
      : window.setInterval(refresh, incidentRefreshMs)
    return () => {
      disposed = true
      refreshRequestRef.current += 1
      if (timer !== null) window.clearInterval(timer)
    }
  }, [retryToken, canReadIncidents])

  function selectIncident(id) {
    const incident = findIncident(incidents, id)
    if (!incident) {
      selectedIdRef.current = null
      setSelected(null)
      setSelectionLoading(false)
      setSelectionError('That incident is no longer in the current candidate list. Refresh and select an available incident.')
      return
    }

    selectedIdRef.current = id
    setSelected(incident)
    setSelectionError('')
    setSelectionLoading(false)
    setView('overview')
  }

  const openIncident = useCallback((incident) => {
    selectedIdRef.current = incident.incident_id
    setSelected(incident)
    setSelectionError('')
    setSelectionLoading(false)
    setView('overview')
    setPage('dashboard')
  }, [])

  const syncIncidentList = useCallback((data) => {
    setIncidents(data)
  }, [])

  const candidateCount = incidents.length
  return <div className="app-shell">
    <header className="topbar"><a className="brand" href="/"><span className="brand-mark">L</span><span>LightRCA</span></a><p className="console-label">Evidence-led incident investigation.</p><nav className="app-navigation" aria-label="Main navigation"><button type="button" className={page === 'dashboard' ? 'is-active' : ''} onClick={() => setPage('dashboard')}>Incident dashboard</button><button type="button" className={page === 'incident-history' ? 'is-active' : ''} onClick={() => setPage('incident-history')}>Incident History</button><button type="button" className={page === 'failure-injection' ? 'is-active' : ''} onClick={() => setPage('failure-injection')}>Failure Injection Center</button></nav><div className="topbar-meta"><span>{isMockDataEnabled ? 'Demo data' : 'API mode'}</span><span className="divider"></span><span>{candidateCount} current candidates</span><span className="divider"></span>{auth ? <><span>{auth.session.operator_id}</span><button type="button" className="auth-signout" onClick={auth.signOut} disabled={auth.status === 'logging-out'}>{auth.status === 'logging-out' ? 'Signing out…' : 'Sign out'}</button></> : <span className="auth-disabled-status" title="Operator sign-in requires trusted HTTPS for the dashboard and backend API">Sign-in disabled · HTTPS setup pending</span>}</div></header>
    {auth?.error && <div className="operator-auth-inline" role="status">{auth.error}</div>}
    {page === 'incident-history'
      ? <div className="workspace workspace--center">{canReadIncidents ? <IncidentHistory /> : <div className="panel operator-auth-inline" role="alert">Incident History is unavailable because this operator session lacks <code>incident:read</code>.</div>}</div>
      : page === 'failure-injection'
        ? <div className="workspace workspace--center"><FailureInjectionCenter onOpenIncident={openIncident} onIncidentList={syncIncidentList} /></div>
        : <div className="dashboard-container">
            <div className="ops-metrics-bar" role="region" aria-label="Operational telemetry status">
              <div className="ops-metric-item">
                <span className="ops-metric-label">Online Boutique</span>
                <strong className="ops-metric-value">12 Services Monitored</strong>
                <small className="ops-metric-sub">Namespace: default (healthy)</small>
              </div>
              <div className="ops-metric-item">
                <span className="ops-metric-label">Incident Candidates</span>
                <strong className="ops-metric-value">{candidateCount} Active</strong>
                <small className="ops-metric-sub">Sliding window: 15 min</small>
              </div>
              <div className="ops-metric-item">
                <span className="ops-metric-label">Telemetry Pipeline</span>
                <strong className="ops-metric-value">Live Ingestion Active</strong>
                <small className="ops-metric-sub">K8s Logs · Metrics · Readiness</small>
              </div>
              <div className="ops-metric-item">
                <span className="ops-metric-label">Analysis Engine</span>
                <strong className="ops-metric-value">Rules + Evidence Trust</strong>
                <small className="ops-metric-sub">Explainable Causal Attribution</small>
              </div>
            </div>
            <div className="workspace">
              {error ? <div className="error-state" role="alert">Could not load incident data: {error} <button type="button" onClick={() => setRetryToken((value) => value + 1)}>Retry</button></div> : <>
                <IncidentList incidents={incidents} selectedId={selected?.incident_id ?? selectedIdRef.current} onSelect={selectIncident} />
                {loading || (selectionLoading && !selected) ? <div className="loading">Loading incident investigation…</div>
                  : selected ? <div className="investigation-column">
                    {refreshError && <div className="error-state" role="status">Refresh failed: {refreshError}. Showing the last loaded data.</div>}
                    {selectionError && <div className="error-state" role="alert">Could not load selected incident: {selectionError}</div>}
                    <Investigation incident={selected} activeView={view} onViewChange={setView} />
                  </div>
                    : <div className="loading">
                      {selectionError || (refreshError
                        ? `Refresh failed: ${refreshError}`
                        : 'No current incident candidates are available.')}
                    </div>}
              </>}
            </div>
          </div>}
  </div>
}

export default function App() {
  const auth = useOperatorAuth()
  return <OperatorAuthGate auth={auth} onRetry={auth.retry}>
    <DashboardApp auth={auth.status === 'disabled' ? null : auth} />
  </OperatorAuthGate>
}
