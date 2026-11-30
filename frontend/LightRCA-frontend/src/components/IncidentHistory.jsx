import { useEffect, useMemo, useRef, useState } from 'react'
import {
  getPersistedIncident,
  getPersistedIncidentEvidence,
  getPersistedIncidentFailureRuns,
  getPersistedIncidentHistory,
  getPersistedIncidents,
  isMockDataEnabled,
} from '../services/api'

const PAGE_SIZE = 50

function formatTimestamp(value) {
  if (!value) return 'Unavailable'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Unavailable'
  return `${date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' })} UTC`
}

function statusClass(status) {
  return `history-status history-status--${String(status || 'unknown').toLowerCase()}`
}

function requestError(error) {
  if (error?.status === 503) {
    return `Persistent incident history is unavailable or disabled. ${error.message || ''}`.trim()
  }
  if (error?.status === 401) return 'Your operator session expired or was revoked. Sign in again to continue.'
  if (error?.status === 403) return 'Your authenticated operator session does not have permission to read incident history.'
  return error?.message || 'The incident history request failed.'
}

function sinceAsIso(value) {
  if (!value) return undefined
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString()
}

function JsonValue({ value }) {
  if (value === null || value === undefined) return <span>Unavailable</span>
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2)
  return <pre className="history-json">{text}</pre>
}

function MetadataField({ label, children }) {
  return <div className="history-field"><dt>{label}</dt><dd>{children ?? 'Unavailable'}</dd></div>
}

function classifyEvidence(item) {
  const raw = `${item.source_kind || ''} ${item.snapshot?.type || ''}`.toLowerCase()
  if (raw.includes('log')) return 'log'
  if (raw.includes('metric')) return 'metric'
  if (raw.includes('kuber') || raw.includes('k8s') || raw.includes('state')) return 'kubernetes'
  return 'other'
}

function extractEvidenceSummary(item) {
  const kind = classifyEvidence(item)
  const snap = item.snapshot || {}
  if (kind === 'log') {
    const msg = snap.message || snap.error_details || snap.support_reason || ''
    if (msg) {
      const patterns = [
        /connection refused/i,
        /dial tcp [0-9.:]+: connect: connection refused/i,
        /code = Unavailable/i,
        /Simulated payment failure injected/i,
        /RedisConnectionException/i,
        /ConnectTimeout/i,
        /Service unavailable/i,
        /Payment declined/i,
        /Out of stock/i,
      ]
      for (const p of patterns) {
        const match = msg.match(p)
        if (match) return match[0]
      }
      const firstLine = msg.split('\n')[0].trim()
      return firstLine.length > 140 ? `${firstLine.slice(0, 140)}…` : firstLine
    }
    return 'Log event recorded'
  }
  if (kind === 'metric') {
    const label = snap.label || snap.metric_name || 'Metric'
    const val = snap.value !== undefined ? snap.value : ''
    const unit = snap.unit || ''
    const parts = []
    if (snap.cpu_usage !== undefined) parts.push(`CPU: ${snap.cpu_usage}m`)
    if (snap.memory_usage !== undefined) parts.push(`Mem: ${Math.round(snap.memory_usage / 1024 / 1024)}MB`)
    const usageStr = parts.length ? ` (${parts.join(', ')})` : ''
    return `${label}${val !== '' ? `: ${val} ${unit}` : ''}${usageStr}`.trim() || 'Observed telemetry metric sample'
  }
  if (kind === 'kubernetes') {
    if (snap.ready_replicas !== undefined && snap.desired_replicas !== undefined) {
      return `Deployment readiness: ${snap.ready_replicas}/${snap.desired_replicas} replicas ready${snap.deployment_name ? ` (${snap.deployment_name})` : ''}`
    }
    return snap.message || snap.reason || 'Kubernetes workload state sample'
  }
  return item.evidence_key || 'Correlated telemetry observation'
}

function HistoryEvidenceSection({ evidence = [], errors = {}, loading = false }) {
  const [filter, setFilter] = useState('all')
  const [visibleLimit, setVisibleLimit] = useState(5)
  const [expandedIds, setExpandedIds] = useState(() => new Set())

  const counts = useMemo(() => {
    let log = 0, metric = 0, kubernetes = 0, other = 0
    for (const item of evidence) {
      const k = classifyEvidence(item)
      if (k === 'log') log++
      else if (k === 'metric') metric++
      else if (k === 'kubernetes') kubernetes++
      else other++
    }
    return { all: evidence.length, log, metric, kubernetes, other }
  }, [evidence])

  const filteredEvidence = useMemo(() => {
    if (filter === 'all') return evidence
    return evidence.filter(item => classifyEvidence(item) === filter)
  }, [evidence, filter])

  const displayedEvidence = useMemo(() => {
    return filteredEvidence.slice(0, visibleLimit)
  }, [filteredEvidence, visibleLimit])

  const toggleExpand = (id) => {
    setExpandedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const toggleExpandAllVisible = () => {
    if (expandedIds.size >= displayedEvidence.length && displayedEvidence.length > 0) {
      setExpandedIds(new Set())
    } else {
      setExpandedIds(new Set(displayedEvidence.map(item => item.evidence_id || item.evidence_key)))
    }
  }

  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">Immutable redacted records</p>
          <h2>Evidence snapshots</h2>
        </div>
        <span className="count">{evidence.length}</span>
      </div>

      {errors.evidence && <p className="history-inline-error" role="status">Evidence unavailable: {errors.evidence}</p>}
      {loading && <p className="subtle" role="status">Loading evidence…</p>}
      {!loading && !errors.evidence && evidence.length === 0 && (
        <p className="empty-state">No evidence snapshots are stored for this incident.</p>
      )}

      {evidence.length > 0 && (
        <>
          <div className="evidence-filter-bar">
            <button
              type="button"
              className={`evidence-filter-pill ${filter === 'all' ? 'is-active' : ''}`}
              onClick={() => { setFilter('all'); setVisibleLimit(5) }}
            >
              All <span className="pill-badge">{counts.all}</span>
            </button>
            <button
              type="button"
              className={`evidence-filter-pill ${filter === 'log' ? 'is-active' : ''}`}
              onClick={() => { setFilter('log'); setVisibleLimit(5) }}
            >
              Logs <span className="pill-badge">{counts.log}</span>
            </button>
            <button
              type="button"
              className={`evidence-filter-pill ${filter === 'metric' ? 'is-active' : ''}`}
              onClick={() => { setFilter('metric'); setVisibleLimit(5) }}
            >
              Metrics <span className="pill-badge">{counts.metric}</span>
            </button>
            {counts.kubernetes > 0 && (
              <button
                type="button"
                className={`evidence-filter-pill ${filter === 'kubernetes' ? 'is-active' : ''}`}
                onClick={() => { setFilter('kubernetes'); setVisibleLimit(5) }}
              >
                K8s Events <span className="pill-badge">{counts.kubernetes}</span>
              </button>
            )}
            <button
              type="button"
              className="action-button-mini action-button-mini--secondary"
              style={{ marginLeft: 'auto' }}
              onClick={toggleExpandAllVisible}
            >
              {expandedIds.size >= displayedEvidence.length && displayedEvidence.length > 0
                ? 'Collapse visible'
                : 'Expand visible'}
            </button>
          </div>

          <div className="evidence-list">
            {displayedEvidence.map((item) => {
              const itemKey = item.evidence_id || item.evidence_key
              const kind = classifyEvidence(item)
              const isExpanded = expandedIds.has(itemKey)

              return (
                <article className="evidence-item history-evidence-item" key={itemKey}>
                  <div className="evidence-compact-header">
                    <span className={`evidence-badge evidence-badge--${kind}`}>{kind}</span>
                    <strong>{item.service_name || 'Unknown service'}</strong>
                    {item.pod_name && <small className="subtle">Pod: {item.pod_name}</small>}
                    <time className="event-time">{formatTimestamp(item.observed_at)}</time>
                    <button
                      type="button"
                      className={`action-button-mini ${isExpanded ? 'action-button-mini--secondary' : ''}`}
                      onClick={() => toggleExpand(itemKey)}
                      aria-expanded={isExpanded}
                    >
                      {isExpanded ? 'Hide details ▴' : 'View details ▾'}
                    </button>
                  </div>

                  <p className="evidence-summary-text">{extractEvidenceSummary(item)}</p>
                  <p className="evidence-id-meta">
                    Evidence ID: {item.evidence_id || 'Unavailable'} · Source record: {item.source_record_id ?? 'Unavailable'}
                  </p>

                  {isExpanded && (
                    <div className="evidence-expand-tray">
                      <p>
                        Service: {item.service_name || 'Unavailable'} · Namespace: {item.namespace || 'Unavailable'} · Pod: {item.pod_name || 'Unavailable'}
                      </p>
                      <p>
                        Captured: {formatTimestamp(item.captured_at)} · Content hash: {item.content_hash || 'Unavailable'}
                      </p>
                      <JsonValue value={item.snapshot} />
                    </div>
                  )}
                </article>
              )
            })}
          </div>

          <div className="evidence-footer-controls">
            <span className="evidence-footer-stats">
              Showing 1–{displayedEvidence.length} of {filteredEvidence.length} records
              {filter !== 'all' ? ` (filtered from ${evidence.length} total)` : ''}
            </span>
            <div className="evidence-footer-actions">
              {visibleLimit < filteredEvidence.length && (
                <>
                  <button
                    type="button"
                    className="action-button-mini"
                    onClick={() => setVisibleLimit(lim => Math.min(lim + 10, filteredEvidence.length))}
                  >
                    Load 10 more
                  </button>
                  <button
                    type="button"
                    className="action-button-mini action-button-mini--secondary"
                    onClick={() => setVisibleLimit(filteredEvidence.length)}
                  >
                    Show all ({filteredEvidence.length})
                  </button>
                </>
              )}
              {visibleLimit > 5 && (
                <button
                  type="button"
                  className="action-button-mini action-button-mini--secondary"
                  onClick={() => setVisibleLimit(5)}
                >
                  Show fewer (5)
                </button>
              )}
            </div>
          </div>
        </>
      )}
    </section>
  )
}

function HistoryTimelineSection({ events = [], incident = {}, errors = {}, loading = false }) {
  const [expandedGroupIds, setExpandedGroupIds] = useState(() => new Set())
  const [expandedEventIds, setExpandedEventIds] = useState(() => new Set())
  const [groupVisibleLimits, setGroupVisibleLimits] = useState({})

  const summary = useMemo(() => {
    let detections = 0
    let evidenceCount = 0
    for (const e of events) {
      if (e.event_type === 'detected') detections++
      else if (e.event_type === 'evidence_added') evidenceCount++
    }
    return {
      total: events.length,
      detections,
      evidenceCount,
      recovery: incident.recovery_status === 'verified' ? 'Verified' : (incident.recovery_status || 'Pending'),
      status: incident.status || 'detected',
    }
  }, [events, incident])

  const timelineBlocks = useMemo(() => {
    const blocks = []
    let currentGroup = null

    for (let i = 0; i < events.length; i++) {
      const ev = events[i]
      if (ev.event_type === 'evidence_added') {
        if (!currentGroup) {
          currentGroup = {
            type: 'evidence_group',
            id: `ev-grp-${i}`,
            events: [ev],
            actor: ev.actor,
            firstTime: ev.occurred_at,
            lastTime: ev.occurred_at,
          }
          blocks.push(currentGroup)
        } else {
          currentGroup.events.push(ev)
          currentGroup.lastTime = ev.occurred_at
        }
      } else {
        currentGroup = null
        blocks.push({
          type: 'lifecycle',
          id: ev.event_id || `lifecycle-${i}`,
          event: ev,
        })
      }
    }
    return blocks
  }, [events])

  const toggleGroup = (groupId) => {
    setExpandedGroupIds(prev => {
      const next = new Set(prev)
      if (next.has(groupId)) next.delete(groupId)
      else next.add(groupId)
      return next
    })
  }

  const toggleEventMetadata = (eventId) => {
    setExpandedEventIds(prev => {
      const next = new Set(prev)
      if (next.has(eventId)) next.delete(eventId)
      else next.add(eventId)
      return next
    })
  }

  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">Persisted event records</p>
          <h2>Incident timeline</h2>
        </div>
        <span className="count">{events.length}</span>
      </div>

      {errors.history && <p className="history-inline-error" role="status">Timeline unavailable: {errors.history}</p>}
      {loading && <p className="subtle" role="status">Loading timeline…</p>}
      {!loading && !errors.history && events.length === 0 && (
        <p className="empty-state">No lifecycle events are recorded.</p>
      )}

      {events.length > 0 && (
        <>
          <div className="timeline-milestone-ribbon">
            <span className="timeline-milestone-chip">
              Total events: <strong>{summary.total}</strong>
            </span>
            <span className="timeline-milestone-chip">
              Milestones: <strong>{summary.detections} detected</strong>
            </span>
            <span className="timeline-milestone-chip">
              Correlated evidence: <strong>{summary.evidenceCount} snapshots</strong>
            </span>
            <span className="timeline-milestone-chip">
              Recovery: <strong>{summary.recovery}</strong>
            </span>
          </div>

          <div className="timeline">
            {timelineBlocks.map((block) => {
              if (block.type === 'evidence_group') {
                const isGroupExpanded = expandedGroupIds.has(block.id)
                const groupSubLimit = groupVisibleLimits[block.id] || 5
                const visibleSubEvents = block.events.slice(0, groupSubLimit)

                return (
                  <article className="timeline-event history-timeline-event" key={block.id}>
                    <span className="timeline-pin timeline-pin--evidence-group" />
                    <time dateTime={block.firstTime || undefined}>
                      {formatTimestamp(block.firstTime)}
                    </time>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                        <strong>Correlated Evidence Batch · {block.events.length} records</strong>
                        <button
                          type="button"
                          className="action-button-mini action-button-mini--secondary"
                          onClick={() => toggleGroup(block.id)}
                          aria-expanded={isGroupExpanded}
                        >
                          {isGroupExpanded ? 'Hide evidence events ▴' : `Show all ${block.events.length} events ▾`}
                        </button>
                      </div>
                      <p className="subtle">
                        Telemetry logs & metrics automatically correlated and linked to incident by <em>{block.actor || 'detector'}</em>.
                      </p>

                      {isGroupExpanded && (
                        <div className="timeline-group-card">
                          <div style={{ display: 'grid', gap: '8px' }}>
                            {visibleSubEvents.map((ev) => {
                              const evId = ev.event_id || ev.idempotency_key
                              const evExpanded = expandedEventIds.has(evId)
                              return (
                                <div key={evId} style={{ padding: '6px 0', borderBottom: '1px dashed #d5dedb' }}>
                                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                                    <span style={{ font: '11px DM Mono, monospace', color: '#556c6d' }}>
                                      {formatTimestamp(ev.occurred_at)} · {ev.details?.evidence_key || ev.idempotency_key || 'evidence_added'}
                                    </span>
                                    <button
                                      type="button"
                                      className="action-button-mini action-button-mini--secondary"
                                      style={{ padding: '2px 8px', fontSize: '9px' }}
                                      onClick={() => toggleEventMetadata(evId)}
                                    >
                                      {evExpanded ? 'Hide ▴' : 'Details ▾'}
                                    </button>
                                  </div>
                                  {evExpanded && ev.details && (
                                    <div className="timeline-metadata-drawer">
                                      <JsonValue value={ev.details} />
                                    </div>
                                  )}
                                </div>
                              )
                            })}
                          </div>
                          {groupSubLimit < block.events.length && (
                            <div style={{ marginTop: '10px', display: 'flex', gap: '8px' }}>
                              <button
                                type="button"
                                className="action-button-mini"
                                onClick={() => setGroupVisibleLimits(prev => ({ ...prev, [block.id]: Math.min((prev[block.id] || 5) + 15, block.events.length) }))}
                              >
                                Load 15 more ({block.events.length - groupSubLimit} remaining)
                              </button>
                              <button
                                type="button"
                                className="action-button-mini action-button-mini--secondary"
                                onClick={() => setGroupVisibleLimits(prev => ({ ...prev, [block.id]: block.events.length }))}
                              >
                                Show all ({block.events.length})
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  </article>
                )
              }

              const event = block.event
              const evId = event.event_id || block.id
              const isMetadataExpanded = expandedEventIds.has(evId)

              const isDetected = event.event_type === 'detected'
              const isVerified = event.event_type === 'recovery_verified' || event.to_status === 'resolved'
              const pinClass = isDetected
                ? 'timeline-pin--critical'
                : isVerified
                ? 'timeline-pin--verified'
                : 'timeline-pin--warning'

              return (
                <article className="timeline-event history-timeline-event" key={evId}>
                  <span className={`timeline-pin ${pinClass}`} />
                  <time dateTime={event.occurred_at || undefined}>
                    {formatTimestamp(event.occurred_at)}
                  </time>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                      <strong>{String(event.event_type || 'event').replaceAll('_', ' ')}</strong>
                      {event.details && (
                        <button
                          type="button"
                          className="action-button-mini action-button-mini--secondary"
                          onClick={() => toggleEventMetadata(evId)}
                          aria-expanded={isMetadataExpanded}
                        >
                          {isMetadataExpanded ? 'Hide metadata ▴' : 'View event metadata ▾'}
                        </button>
                      )}
                    </div>
                    <p>
                      <span className="timeline-transition-badge">
                        {event.from_status || '—'} → {event.to_status || '—'}
                      </span>
                      {' · '}Actor: {event.actor || 'Unknown actor'}
                    </p>
                    {event.details && (
                      <div className="timeline-metadata-drawer">
                        <JsonValue value={event.details} />
                      </div>
                    )}
                  </div>
                </article>
              )
            })}
          </div>
        </>
      )}
    </section>
  )
}

function HistoryIncidentDetail({ incident, events, evidence, runs, errors, loading, error, onRetry }) {
  if (!incident && loading) return <section className="panel history-detail"><p className="loading" role="status">Loading incident details…</p></section>
  if (!incident && error) return <section className="panel history-detail"><div className="history-alert" role="alert"><p>{error}</p><button type="button" className="action-button" onClick={onRetry}>Retry detail</button></div></section>
  if (!incident) return <section className="panel history-detail"><p className="empty-state">Select a historical incident to inspect its details and evidence.</p></section>

  const confidence = incident.confidence !== null && incident.confidence !== undefined && Number.isFinite(Number(incident.confidence))
    ? `${Math.round(Number(incident.confidence) * 100)}%`
    : 'Unavailable'
  const trust = incident.trust_score !== null && incident.trust_score !== undefined && Number.isFinite(Number(incident.trust_score))
    ? `${incident.trust_score}%`
    : 'Unavailable'

  return <section className="history-detail investigation" aria-label="Historical incident details">
    <header className="incident-summary">
      <div>
        <p className="eyebrow">Persistent incident · UUID</p>
        <h1>{incident.affected_service || 'Unknown service'}</h1>
        <p className="subtle history-uuid">{incident.incident_id}</p>
      </div>
      <span className={statusClass(incident.status)}>{incident.status || 'unknown'}</span>
    </header>

    {error && <div className="history-alert" role="alert"><span>{error}</span><button type="button" className="action-button" onClick={onRetry}>Retry</button></div>}

    <section className="panel">
      <div className="panel-heading"><div><p className="eyebrow">Stored incident record</p><h2>Summary</h2></div></div>
      <dl className="history-fields">
        <MetadataField label="Affected service">{incident.affected_service}</MetadataField>
        <MetadataField label="Affected component">{incident.affected_component}</MetadataField>
        <MetadataField label="Namespace">{incident.namespace}</MetadataField>
        <MetadataField label="First detected">{formatTimestamp(incident.first_detected_at)}</MetadataField>
        <MetadataField label="Last evidence">{formatTimestamp(incident.last_evidence_at)}</MetadataField>
        <MetadataField label="Last updated">{formatTimestamp(incident.last_updated_at)}</MetadataField>
        <MetadataField label="Root-cause hypothesis">{incident.root_cause_hypothesis}</MetadataField>
        <MetadataField label="RCA confidence">{confidence} <small>Backend estimate; not a calibrated probability.</small></MetadataField>
        <MetadataField label="Evidence quality">{trust} <small>Evidence-quality score; not a probability.</small></MetadataField>
        <MetadataField label="Evidence-quality status">{incident.trust_status}</MetadataField>
        <MetadataField label="Detection source">{incident.detection_source}</MetadataField>
        <MetadataField label="Recovery status">{incident.recovery_status}</MetadataField>
        <MetadataField label="Recovery verified at">{formatTimestamp(incident.recovery_verified_at)}</MetadataField>
        <MetadataField label="Resolved at">{formatTimestamp(incident.resolved_at)}</MetadataField>
        <MetadataField label="Resolved by">{incident.resolved_by}</MetadataField>
        <MetadataField label="Resolution kind">{incident.resolution_kind}</MetadataField>
        <MetadataField label="Resolution reason">{incident.resolution_reason}</MetadataField>
        <MetadataField label="Record version">{incident.version}</MetadataField>
        <MetadataField label="Analysis method">{incident.analysis_method || (incident.ai_explanation ? 'rules+ollama' : 'rules_only')}</MetadataField>
        <MetadataField label="AI explanation status">{incident.ai_explanation_status || (incident.ai_explanation ? 'completed' : 'unavailable')}</MetadataField>
      </dl>
      {incident.ai_explanation ? (
        <div className="history-explanation" style={{ marginTop: '16px', padding: '16px', background: '#f8f9fa', borderRadius: '8px', borderLeft: '4px solid #1a73e8' }}>
          <h3 style={{ fontSize: '14px', margin: '0 0 8px 0', color: '#1a73e8' }}>Ollama AI Explanation (Genuine LLM Synthesis)</h3>
          <p style={{ whiteSpace: 'pre-wrap', margin: 0, fontSize: '13px', lineHeight: 1.5 }}>{incident.ai_explanation}</p>
        </div>
      ) : incident.explanation ? (
        <div className="history-explanation" style={{ marginTop: '16px', padding: '16px', background: '#f8f9fa', borderRadius: '8px', borderLeft: '4px solid #5f6368' }}>
          <h3 style={{ fontSize: '14px', margin: '0 0 8px 0', color: '#5f6368' }}>Rule-Based Explanation (Deterministic)</h3>
          <p style={{ whiteSpace: 'pre-wrap', margin: 0, fontSize: '13px', lineHeight: 1.5 }}>{incident.explanation}</p>
        </div>
      ) : null}
      <p className="note">A root-cause hypothesis is not a confirmed cause. RCA confidence is a heuristic score, and evidence trust reflects telemetry data quality and recency, not probability.</p>
    </section>

    <section className="panel">
      <div className="panel-heading"><div><p className="eyebrow">Operator controls</p><h2>Lifecycle actions</h2></div></div>
      <p className="subtle">Read-only in this browser. The backend requires an operator bearer capability, but this frontend has no secure credential broker. No token is embedded or stored here. To enable lifecycle changes, integrate an authenticated server-side operator session that forwards authorization without exposing the capability to the static bundle.</p>
      <div className="history-action-row"><button type="button" className="action-button" disabled>Mark investigating</button><button type="button" className="action-button" disabled>Resolve incident</button></div>
      <p className="note">Resolution requires actor and reason. Verified recovery is shown only when the backend record contains explicit recovery verification; quiet telemetry is not treated as recovery.</p>
    </section>

    <HistoryTimelineSection
      events={events}
      incident={incident}
      errors={errors}
      loading={loading}
    />

    <HistoryEvidenceSection
      evidence={evidence}
      errors={errors}
      loading={loading}
    />

    <section className="panel">
      <div className="panel-heading"><div><p className="eyebrow">Recorded relationships</p><h2>Failure-injection runs</h2></div><span className="count">{runs.length}</span></div>
      <p className="note history-causation-note">An association between an incident and a failure-injection run does not establish causation.</p>
      {errors.runs && <p className="history-inline-error" role="status">Run associations unavailable: {errors.runs}</p>}
      {loading && <p className="subtle" role="status">Loading run associations…</p>}
      {!loading && !errors.runs && runs.length === 0 && <p className="empty-state">No failure-injection runs are associated with this incident.</p>}
      <div className="evidence-list">
        {runs.map((run) => <article className="evidence-item" key={`${run.run_id}-${run.linked_at}`}>
          <strong>{run.run_id}</strong>
          <p>{run.link_kind || 'Unknown association'} · linked {formatTimestamp(run.linked_at)} · by {run.linked_by || 'Unknown operator'}</p>
          {run.rationale && <p>Rationale: {run.rationale}</p>}
          <p className="note">Causation claim: {run.causation_claim === false ? 'No' : 'Not provided'}</p>
        </article>)}
      </div>
    </section>
  </section>
}

export { HistoryIncidentDetail, requestError as getIncidentHistoryErrorMessage }

export default function IncidentHistory({ mockMode = isMockDataEnabled }) {
  const [formFilters, setFormFilters] = useState({ status: 'active', service: '', namespace: '', since: '' })
  const [filters, setFilters] = useState({ status: 'active', service: '', namespace: '', since: '' })
  const [cursorStack, setCursorStack] = useState([null])
  const [pageIndex, setPageIndex] = useState(0)
  const [page, setPage] = useState(null)
  const [listLoading, setListLoading] = useState(false)
  const [listError, setListError] = useState('')
  const [retry, setRetry] = useState(0)
  const [selectedId, setSelectedId] = useState(null)
  const [incident, setIncident] = useState(null)
  const [events, setEvents] = useState([])
  const [evidence, setEvidence] = useState([])
  const [runs, setRuns] = useState([])
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [subresourceErrors, setSubresourceErrors] = useState({})
  const detailRequestRef = useRef(0)
  const listRequestRef = useRef(0)
  const pageCursor = cursorStack[pageIndex] ?? null

  useEffect(() => {
    if (mockMode) return undefined
    let active = true
    const requestId = ++listRequestRef.current
    setListLoading(true)
    setListError('')
    getPersistedIncidents({
      ...filters,
      since: sinceAsIso(filters.since),
      limit: PAGE_SIZE,
      cursor: pageCursor,
    }).then((result) => {
      if (!active || requestId !== listRequestRef.current) return
      if (!result || !Array.isArray(result.items) || !(result.next_cursor === null || typeof result.next_cursor === 'string')) {
        throw new Error('Incident history response did not match the expected page schema.')
      }
      setPage(result)
    }).catch((error) => {
      if (active && requestId === listRequestRef.current) setListError(requestError(error))
    }).finally(() => {
      if (active && requestId === listRequestRef.current) setListLoading(false)
    })
    return () => { active = false }
  }, [filters, pageCursor, retry, mockMode])

  useEffect(() => {
    if (!selectedId || mockMode) {
      setIncident(null)
      setEvents([])
      setEvidence([])
      setRuns([])
      setDetailError('')
      setSubresourceErrors({})
      return undefined
    }
    let active = true
    const requestId = ++detailRequestRef.current
    setDetailLoading(true)
    setDetailError('')
    setSubresourceErrors({})
    setIncident(null)
    setEvents([])
    setEvidence([])
    setRuns([])
    Promise.allSettled([
      getPersistedIncident(selectedId),
      getPersistedIncidentHistory(selectedId),
      getPersistedIncidentEvidence(selectedId),
      getPersistedIncidentFailureRuns(selectedId),
    ]).then(([detailResult, eventResult, evidenceResult, runResult]) => {
      if (!active || requestId !== detailRequestRef.current) return
      if (detailResult.status === 'rejected') {
        setIncident(null)
        setDetailError(requestError(detailResult.reason))
      } else {
        setIncident(detailResult.value)
      }
      const nextErrors = {}
      if (eventResult.status === 'fulfilled') setEvents(eventResult.value?.events ?? [])
      else { setEvents([]); nextErrors.history = requestError(eventResult.reason) }
      if (evidenceResult.status === 'fulfilled') setEvidence(evidenceResult.value?.evidence ?? [])
      else { setEvidence([]); nextErrors.evidence = requestError(evidenceResult.reason) }
      if (runResult.status === 'fulfilled') setRuns(runResult.value?.runs ?? [])
      else { setRuns([]); nextErrors.runs = requestError(runResult.reason) }
      setSubresourceErrors(nextErrors)
    }).catch((error) => {
      if (active && requestId === detailRequestRef.current) setDetailError(requestError(error))
    }).finally(() => {
      if (active && requestId === detailRequestRef.current) setDetailLoading(false)
    })
    return () => { active = false }
  }, [selectedId, retry, mockMode])

  function applyFilters(event) {
    event.preventDefault()
    setFilters({ ...formFilters })
    setCursorStack([null])
    setPageIndex(0)
    setSelectedId(null)
  }

  function goNext() {
    if (!page?.next_cursor || listLoading) return
    setCursorStack((current) => [...current.slice(0, pageIndex + 1), page.next_cursor])
    setPageIndex((current) => current + 1)
  }

  function goPrevious() {
    if (pageIndex === 0 || listLoading) return
    setPageIndex((current) => current - 1)
  }

  function retryAll() {
    setRetry((current) => current + 1)
  }

  return <main className="incident-history-page">
    <header className="failure-center__intro">
      <div>
        <p className="eyebrow">Durable UUID records · separate from live candidates</p>
        <h1>Incident History</h1>
        <p className="subtle">Stored incident records, lifecycle events, and redacted evidence snapshots.</p>
      </div>
    </header>

    {mockMode ? <section className="panel history-alert" role="status">
      <h2>Persistent history is not included in mock data</h2>
      <p>The current demo dataset contains live candidate examples only. Set <code>VITE_USE_MOCK_DATA=false</code> to request durable UUID incidents from the backend. The live-candidate dashboard remains available in mock mode.</p>
    </section> : <>
      <section className="panel" aria-label="Incident history filters">
        <div className="panel-heading"><div><p className="eyebrow">Backend-supported filters</p><h2>Filter history</h2></div></div>
        <form className="history-filters" onSubmit={applyFilters}>
          <label>Status<select value={formFilters.status} onChange={(event) => setFormFilters((value) => ({ ...value, status: event.target.value }))}>
            <option value="all">All statuses</option>
            <option value="active">Active (detected + investigating)</option>
            <option value="detected">Detected</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select></label>
          <label>Service<input value={formFilters.service} onChange={(event) => setFormFilters((value) => ({ ...value, service: event.target.value }))} placeholder="Any service" /></label>
          <label>Namespace<input value={formFilters.namespace} onChange={(event) => setFormFilters((value) => ({ ...value, namespace: event.target.value }))} placeholder="Any namespace" /></label>
          <label>Evidence since<input type="datetime-local" value={formFilters.since} onChange={(event) => setFormFilters((value) => ({ ...value, since: event.target.value }))} /></label>
          <button type="submit" className="action-button" disabled={listLoading}>Apply filters</button>
        </form>
        <p className="note">Results are ordered by newest first (created_at). Pages use the backend cursor; page size is {PAGE_SIZE}.</p>
      </section>

      {listError && <div className="history-alert" role="alert"><span>{listError}</span><button type="button" className="action-button" onClick={retryAll}>Retry</button></div>}

      <div className="history-layout">
        <section className="panel history-list-panel" aria-label="Persisted incidents">
          <div className="panel-heading"><div><p className="eyebrow">Persistent incident records</p><h2>Incidents</h2></div><span className="count">{page?.items?.length ?? 0}</span></div>
          {listLoading && <p className="subtle" role="status">Loading incident history…</p>}
          {!listLoading && !listError && (page?.items?.length ?? 0) === 0 && <p className="empty-state">No persisted incidents match these filters.</p>}
          <div className="history-record-list">
            {(page?.items ?? []).map((record) => <button type="button" key={record.incident_id} className={`history-record ${selectedId === record.incident_id ? 'is-selected' : ''}`} onClick={() => setSelectedId(record.incident_id)}>
              <div className="history-record__top"><span className="history-uuid">{record.incident_id}</span><span className={statusClass(record.status)}>{record.status}</span></div>
              <strong>{record.affected_service || 'Unknown service'}</strong>
              <span className="history-hypothesis">{record.root_cause_hypothesis || 'No root-cause hypothesis stored'}</span>
              <div className="history-record__timestamps">
                <small>Detected: {formatTimestamp(record.first_detected_at || record.created_at)}</small>
                <small>Last evidence: {formatTimestamp(record.last_evidence_at)}</small>
                <small>Updated: {formatTimestamp(record.last_updated_at)}</small>
              </div>
            </button>)}
          </div>
          <div className="history-pagination">
            <button type="button" className="action-button action-button--secondary" onClick={goPrevious} disabled={pageIndex === 0 || listLoading}>Previous</button>
            <span>Page {pageIndex + 1}</span>
            <button type="button" className="action-button action-button--secondary" onClick={goNext} disabled={!page?.next_cursor || listLoading}>Next</button>
          </div>
        </section>

        <HistoryIncidentDetail
          incident={incident}
          events={events}
          evidence={evidence}
          runs={runs}
          errors={subresourceErrors}
          loading={detailLoading}
          error={detailError}
          onRetry={retryAll}
        />
      </div>
    </>}
  </main>
}
