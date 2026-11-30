import { useEffect, useMemo, useRef, useState } from 'react'
import {
  confirmFailureInjection,
  getFailureInjectionHistory,
  getFailureInjectionReadiness,
  getFailureInjectionRunStatus,
  getFailureInjectionStatus,
  getLiveIncidents,
  startFailureInjection,
} from '../services/api'
import {
  canConfirmExperiment,
  getRunPresentation,
  getScenarioPreflight,
  selectTrackedRun,
} from '../services/failureInjectionViewModel'

const SCENARIOS = [
  { name: 'ProductCatalog', target: 'productcatalogservice' },
  { name: 'Cart', target: 'cartservice' },
  { name: 'Checkout', target: 'checkoutservice' },
  { name: 'Payment', target: 'paymentservice' },
  { name: 'Recommendation', target: 'recommendationservice' },
  { name: 'Currency', target: 'currencyservice' },
]

function formatTime(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString()
}

function incidentMatchesTarget(incident, target) {
  return incident.suspected_service === target
    || incident.affected_service === target
    || (incident.evidence ?? []).some((item) => item.service === target)
}

export default function FailureInjectionCenter({ onOpenIncident, onIncidentList }) {
  const [readiness, setReadiness] = useState(null)
  const [status, setStatus] = useState(null)
  const [trackedRunId, setTrackedRunId] = useState(null)
  const [history, setHistory] = useState([])
  const [scenario, setScenario] = useState('ProductCatalog')
  const [duration, setDuration] = useState(90)
  const [preflightLoading, setPreflightLoading] = useState(true)
  const [confirmationOpen, setConfirmationOpen] = useState(false)
  const [acknowledged, setAcknowledged] = useState(false)
  const [starting, setStarting] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [clock, setClock] = useState(Date.now())
  const [linkedIncidents, setLinkedIncidents] = useState([])
  const incidentRefreshRunRef = useRef(null)
  const trackedRunIdRef = useRef(null)

  function trackRun(id) {
    trackedRunIdRef.current = id
    setTrackedRunId(id)
  }

  async function refreshReadiness() {
    setPreflightLoading(true)
    setError('')
    try {
      setReadiness(await getFailureInjectionReadiness())
    } catch (requestError) {
      setError(requestError.message || 'Could not load the read-only preflight.')
    } finally {
      setPreflightLoading(false)
    }
  }

  useEffect(() => {
    let disposed = false
    let statusRequestVersion = 0
    async function initialLoad() {
      const version = ++statusRequestVersion
      const [readyResult, statusResult, historyResult] = await Promise.allSettled([
        getFailureInjectionReadiness(), getFailureInjectionStatus(), getFailureInjectionHistory(),
      ])
      if (disposed) return
      if (readyResult.status === 'fulfilled') setReadiness(readyResult.value)
      else setError(readyResult.reason?.message || 'Could not load the read-only preflight.')
      if (version === statusRequestVersion) {
        if (statusResult.status === 'fulfilled') {
          setStatus(statusResult.value)
          const knownRunId = statusResult.value.active?.run_id || statusResult.value.latest_run?.run_id
          if (knownRunId) trackRun(knownRunId)
        }
        if (historyResult.status === 'fulfilled') setHistory(historyResult.value.runs ?? [])
      }
      setPreflightLoading(false)
    }
    initialLoad()
    const timer = window.setInterval(async () => {
      const version = ++statusRequestVersion
      setClock(Date.now())
      try {
        const trackedId = trackedRunIdRef.current
        const [polledStatus, nextHistory] = await Promise.all([
          trackedId ? Promise.resolve(null) : getFailureInjectionStatus(),
          getFailureInjectionHistory(),
        ])
        const runId = trackedId || polledStatus?.active?.run_id || polledStatus?.latest_run?.run_id
        const nextStatus = runId
          ? await getFailureInjectionRunStatus(runId)
          : (polledStatus ?? {})
        if (!disposed && version === statusRequestVersion) {
          setStatus(nextStatus)
          if (runId && !trackedRunIdRef.current) trackRun(runId)
          setHistory(nextHistory.runs ?? [])
        }
      } catch (requestError) {
        if (!disposed && version === statusRequestVersion) setError(requestError.message || 'Could not refresh experiment status.')
      }
    }, 2000)
    return () => {
      disposed = true
      window.clearInterval(timer)
    }
  }, [])

  const selectedPreflight = getScenarioPreflight(readiness, scenario)
  const activeRun = status?.active ?? null
  const latestRun = selectTrackedRun(trackedRunId, status, status, history)
  const runPresentation = useMemo(
    () => getRunPresentation(latestRun, clock, status?.requires_operator_reconciliation),
    [latestRun, clock, status?.requires_operator_reconciliation],
  )
  const currentRunState = status?.requires_operator_reconciliation
    ? 'operator_reconciliation_required'
    : runPresentation.state
  const currentRunStateLabel = currentRunState.replaceAll('_', ' ')
  const confirmEnabled = canConfirmExperiment({
    scenarioReady: Boolean(selectedPreflight?.available),
    duration,
    acknowledged,
  })

  useEffect(() => {
    if (!latestRun || latestRun.execution_status === 'running'
      || latestRun.execution_status === 'starting'
      || incidentRefreshRunRef.current === latestRun.run_id) return
    incidentRefreshRunRef.current = latestRun.run_id
    let disposed = false
    getLiveIncidents().then((items) => {
      if (disposed || !Array.isArray(items)) return
      setLinkedIncidents(items.filter((item) => incidentMatchesTarget(item, latestRun.target_service)))
      onIncidentList?.(items)
    }).catch(() => {
      if (!disposed) setLinkedIncidents([])
    })
    return () => { disposed = true }
  }, [latestRun?.run_id, latestRun?.execution_status, latestRun?.target_service, onIncidentList])

  async function startConfirmedExperiment() {
    setStarting(true)
    setError('')
    try {
      const confirmation = await confirmFailureInjection(scenario, Number(duration))
      const run = await startFailureInjection(
        scenario, Number(duration), confirmation.confirmation_token,
      )
      trackRun(run.run_id)
      const terminal = ['completed', 'failed', 'not_verified', 'operator_reconciliation_required'].includes(run.execution_status)
      setStatus((current) => ({ ...current, run, latest_run: run, active: terminal ? null : run }))
      setNotice('Experiment started. Keep this page open to watch its bounded window and recovery check.')
      setConfirmationOpen(false)
      setAcknowledged(false)
    } catch (requestError) {
      setError(requestError.message || 'The experiment could not be started.')
      setStarting(false)
      refreshReadiness().catch(() => {})
    } finally {
      setStarting(false)
    }
  }

  return <main className="failure-center">
    <section className="failure-center__intro">
      <div>
        <p className="eyebrow">Local demo only · guarded Kubernetes scenarios</p>
        <h1>Failure Injection Center</h1>
        <p className="subtle">Readiness is checked before confirmation and checked again by the guarded runner. A scenario temporarily makes one selected dependency unavailable.</p>
      </div>
      <button type="button" className="action-button" onClick={refreshReadiness} disabled={preflightLoading || Boolean(activeRun)}>
        {preflightLoading ? 'Checking…' : 'Run read-only preflight'}
      </button>
    </section>

    {!preflightLoading && !readiness?.enabled && <div className="failure-message" role="status">Injection is disabled. For this local demo, set <code>LIGHTRCA_ENABLE_FAILURE_INJECTION=true</code> and launch the backend with <code>python -m backend.local_server</code>, which binds only to <code>127.0.0.1</code>.</div>}
    {readiness?.recovery_required && <div className="failure-message failure-message--danger" role="alert">A recovery-state file is present. Do not start another scenario. Review it and use the guarded recovery script: <code>{readiness.recovery_command}</code></div>}
    {(readiness?.requires_operator_reconciliation || status?.requires_operator_reconciliation) && <div className="failure-message failure-message--danger" role="alert">Persistent experiment coordination state requires operator reconciliation. Check for a running guarded PowerShell scenario, inspect the recovery-state file, and verify the recorded deployment is restored. This lock is never cleared automatically after a backend restart.</div>}
    {error && <div className="failure-message failure-message--danger" role="alert">{error}</div>}
    {notice && <div className="failure-message" role="status">{notice}</div>}

    <section className="failure-preflight panel" aria-label="Read-only readiness checks">
      <div className="panel-heading"><div><p className="eyebrow">Read-only checks</p><h2>Preflight status</h2></div><span className="count">{readiness?.checks?.filter((item) => item.status === 'READY').length ?? 0}/{readiness?.checks?.length ?? 0}</span></div>
      {preflightLoading && <p className="subtle">Checking API, database, Kubernetes, collector, telemetry, and recovery state…</p>}
      <div className="failure-checks">
        {(readiness?.checks ?? []).map((check) => <div className="failure-check" key={`${check.component}-${check.status}`}>
          <span className={`failure-check__status failure-check__status--${check.status === 'READY' ? 'ready' : 'blocked'}`}>{check.status}</span>
          <strong>{check.component}</strong><small>{check.detail}</small>
        </div>)}
      </div>
    </section>

    <section className="failure-scenarios" aria-label="Available failure scenarios">
      {SCENARIOS.map(({ name, target }) => {
        const item = getScenarioPreflight(readiness, name)
        return <article className="failure-scenario panel" key={name}>
          <div className="panel-heading"><div><p className="eyebrow">{name}</p><h2>{target}</h2></div><span className={`failure-check__status failure-check__status--${item?.available ? 'ready' : 'blocked'}`}>{item?.available ? 'Available' : 'Unavailable'}</span></div>
          <p className="failure-scenario__availability">Preflight: {item?.preflight_status ?? 'NOT READY'} · Experiment: {item?.available ? 'available' : 'blocked'}</p>
          <p><strong>Deployment:</strong> <code>{target}</code></p>
          <p><strong>During the test:</strong> {item?.user_action}</p>
          <label className="duration-field">Fault window (60–180 seconds)
            <input type="number" min="60" max="180" step="1" value={duration} onChange={(event) => setDuration(event.target.value === '' ? '' : Number(event.target.value))} disabled={Boolean(activeRun)} />
          </label>
          <div className="failure-warning">Warning: {item?.warning ?? `${target} will temporarily become unavailable.`}</div>
          {!item?.available && <p className="subtle">Unavailable until the relevant preflight checks are READY and injection is enabled.</p>}
          <button type="button" className="action-button" disabled={!item?.available || preflightLoading || Boolean(activeRun) || !Number.isInteger(Number(duration)) || duration < 60 || duration > 180} onClick={() => { setScenario(name); setAcknowledged(false); setConfirmationOpen(true) }}>
            Review and confirm
          </button>
        </article>
      })}
    </section>

    {latestRun && <section className="failure-run panel" aria-live="polite">
      <div className="panel-heading"><div><p className="eyebrow">{currentRunState === 'operator_reconciliation_required' ? 'Operator reconciliation' : activeRun ? (latestRun.process_ended_at ? 'Outcome verification' : 'Experiment in progress') : 'Tracked experiment'}</p><h2>{latestRun.scenario} → {latestRun.target_service}</h2><small>Run ID: {latestRun.run_id}</small></div><span className={`failure-check__status failure-check__status--${currentRunState === 'completed' || currentRunState === 'recovery_verified' ? 'ready' : 'blocked'}`}>{currentRunStateLabel}</span></div>
      <div className="failure-run__grid">
        <p><strong>Started</strong><span>{formatTime(latestRun.started_at)}</span></p>
        <p><strong>Runner started</strong><span>{formatTime(latestRun.process_started_at)}</span></p>
        <p><strong>Runner ended</strong><span>{formatTime(latestRun.process_ended_at)}</span></p>
        <p><strong>Process elapsed</strong><span>{latestRun.process_elapsed_seconds == null ? 'not available' : `${Number(latestRun.process_elapsed_seconds).toFixed(2)}s`}</span></p>
        <p><strong>Configured outage</strong><span>{latestRun.duration_seconds}s</span></p>
        <p><strong>Measured outage</strong><span>{latestRun.measured_outage_seconds == null ? 'not verified' : `${Number(latestRun.measured_outage_seconds).toFixed(2)}s`}</span></p>
        <p><strong>Runner elapsed</strong><span>{runPresentation.elapsedSeconds == null ? (currentRunState === 'operator_reconciliation_required' ? 'stopped; reconciliation required' : activeRun ? 'process exited; verification pending' : 'ended') : `${runPresentation.elapsedSeconds}s`}</span></p>
        <p><strong>Process launched</strong><span>{latestRun.process_launched ? `yes · PID ${latestRun.process_id ?? 'unknown'}` : 'not confirmed'}</span></p>
        <p><strong>Process exit</strong><span>{latestRun.runner_exit_code == null ? 'not finished' : `${latestRun.runner_exit_code}${latestRun.process_exit_success ? ' · success' : ' · nonzero'}`}</span></p>
        <p><strong>Fault activated</strong><span>{latestRun.fault_activated ? formatTime(latestRun.fault_activated_at) : 'not observed'}</span></p>
        <p><strong>Duration verified</strong><span>{latestRun.duration_verified ? 'yes' : 'no'}</span></p>
        <p><strong>Execution</strong><span>{latestRun.execution_outcome}</span></p>
        <p><strong>Recovery verification</strong><span>{latestRun.recovery_status}</span></p>
        <p><strong>RCA candidate</strong><span>{latestRun.incident_detection_outcome}</span></p>
      </div>
      {(latestRun.stdout_path || latestRun.stderr_path) && <p className="subtle">Captured runner output: stdout <code>{latestRun.stdout_path ?? 'unavailable'}</code> · stderr <code>{latestRun.stderr_path ?? 'unavailable'}</code></p>}
      <div className="failure-run__grid" aria-label="Experiment lifecycle milestones">
        {['starting', 'running', 'fault_activated', 'duration_verified', 'recovering', 'recovery_verified', 'outcome_verification', 'completed', 'failed', 'not_verified', 'operator_reconciliation_required'].map((state) => {
          const reached = state === currentRunState
            || (state === 'fault_activated' && latestRun.fault_activated)
            || (state === 'duration_verified' && latestRun.duration_verified)
            || (state === 'recovering' && latestRun.recovery_status === 'recovering')
            || (state === 'recovery_verified' && latestRun.recovery_status === 'verified')
          return <p key={state}><strong>{state.replaceAll('_', ' ')}</strong><span>{reached ? 'reached' : 'pending'}</span></p>
        })}
      </div>
      {activeRun && <p className="subtle">Elapsed time is measured from runner launch and includes preflight and pod shutdown. No cancellation is offered: let the guarded runner finish its automatic restoration path, then the UI checks actual replica readiness.</p>}
      {latestRun.recovery_status === 'recovery_required' && <div className="failure-message failure-message--danger">Recovery is not verified. Preserve the recovery-state file and follow <code>{latestRun.recovery_command}</code> only after confirming the recorded context and namespace.</div>}
      {latestRun.recovery_status === 'not_verified' && !activeRun && <p className="failure-message failure-message--danger">The original replica state was not confirmed. Inspect the runner state and deployment before another test.</p>}
      {(latestRun.recovery_status === 'operator_reconciliation_required' || status?.requires_operator_reconciliation) && <p className="failure-message failure-message--danger">Recovery or process ownership could not be reconciled. The persistent lock remains; reconcile only after the runner is gone, no recovery marker remains, and deployment readiness matches the recorded original count.</p>}
      {!activeRun && latestRun.execution_detail && <p className="subtle">{latestRun.execution_detail}</p>}
      {!activeRun && latestRun.ended_at && <p className="subtle">Ended {formatTime(latestRun.ended_at)}. Outcome: {latestRun.execution_outcome}; restored state is checked independently of runner exit status.</p>}
      {!activeRun && <div className="failure-linked">
        <h3>Incident candidates from the current API snapshot</h3>
        {linkedIncidents.length === 0
          ? <p className="subtle">No candidate currently contains evidence for {latestRun.target_service}. This does not prove the service was healthy.</p>
          : linkedIncidents.map((incident) => <button className="failure-linked__item" type="button" key={incident.incident_id} onClick={() => onOpenIncident?.(incident)}>
            <strong>#{incident.incident_id} · {incident.affected_service}</strong><span>{incident.root_cause}</span><small>{incident.evidence?.length ?? 0} evidence items · RCA confidence {Math.round((incident.confidence ?? 0) * 100)}% · evidence quality {incident.trust_score ?? 'unavailable'} ({incident.trust_status ?? 'unavailable'})</small>
          </button>)}
      </div>}
    </section>}

    <section className="failure-history panel">
      <div className="panel-heading"><div><p className="eyebrow">Local record · latest 50</p><h2>Experiment history</h2></div><span className="count">{history.length}</span></div>
      {history.length === 0 ? <p className="subtle">No completed experiments recorded by this backend process.</p> : <div className="failure-history__scroll"><table><thead><tr><th>Scenario / target</th><th>Started · duration</th><th>Execution</th><th>Recovery</th><th>RCA detection</th></tr></thead><tbody>
        {history.map((run) => <tr key={run.run_id}><td>{run.scenario} · {run.target_service}</td><td>{formatTime(run.started_at)} · {run.duration_seconds}s</td><td>{run.execution_outcome}</td><td>{run.recovery_status}</td><td>{run.incident_detection_outcome}{run.incident_ids?.length ? ` · ${run.incident_ids.map((id) => `#${id}`).join(', ')}` : ''}</td></tr>)}
      </tbody></table></div>}
    </section>

    {confirmationOpen && <div className="failure-dialog-backdrop"><section className="failure-dialog panel" role="dialog" aria-modal="true" aria-labelledby="failure-confirm-title">
      <p className="eyebrow">Explicit confirmation</p><h2 id="failure-confirm-title">Temporarily disable {selectedPreflight?.target_service ?? scenario}?</h2>
      <p>This will make <code>{selectedPreflight?.target_service}</code> unavailable in the <code>default</code> namespace for {duration} seconds. The guarded runner will restore the original replica count automatically and verify readiness.</p>
      <label className="failure-ack"><input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} /> I understand this changes a live Kubernetes workload and I am ready to perform the listed Online Boutique operation.</label>
      <div className="failure-dialog__actions"><button type="button" className="action-button action-button--secondary" onClick={() => setConfirmationOpen(false)} disabled={starting}>Go back</button><button type="button" className="action-button" disabled={!confirmEnabled || starting} onClick={startConfirmedExperiment}>{starting ? 'Rechecking and starting…' : 'Confirm and start'}</button></div>
    </section></div>}
  </main>
}
