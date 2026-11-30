
import { useEffect, useMemo, useState } from 'react'
import SeverityBadge from './SeverityBadge'
import { getIncident } from '../services/api'

function Panel({ title, subtitle, children, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading">
        <div>
          <p className="eyebrow">{subtitle}</p>
          <h2>{title}</h2>
        </div>
      </div>
      {children}
    </section>
  )
}

// Frontend defense-in-depth only.
// Sensitive values must also be redacted by the backend.
function sanitizeLogText(value) {
  if (!value) return ''

  let text = String(value)
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, ' ')
    .replace(/\\"/g, '"')
    .replace(/\\'/g, "'")

  // Remove common nested card-detail objects.
  text = text.replace(
    /"?(?:credit_card|payment_card|card_details)"?\s*:\s*\{[^{}]*(?:\{[^{}]*\}[^{}]*)?\}/gi,
    '[PAYMENT DETAILS REDACTED]'
  )

  // Redact sensitive JSON key/value pairs.
  const sensitiveKey =
    '(?:credit_card_number|card_number|pan|credit_card_cvv|cvv|cvc|security_code|credit_card_expiration_month|credit_card_expiration_year|expiration_month|expiration_year|expiry|expiration|password|access_token|refresh_token|authorization|secret)'

  text = text.replace(
    new RegExp(
      `("?${sensitiveKey}"?\\s*:\\s*)("(?:\\\\.|[^"\\\\])*"|[^,}\\s]+)`,
      'gi'
    ),
    '$1"[REDACTED]"'
  )

  // Hide long digit sequences that may resemble card/account numbers.
  text = text.replace(/\b(?:\d[ -]?){13,19}\b/g, '[REDACTED NUMBER]')

  // Hide transaction detail strings and common card identifiers.
  text = text.replace(
    /transaction processed:?.*?(?=(?:\\n|\n|$))/gi,
    'Transaction processed; payment details hidden'
  )

  text = text.replace(
    /\b(?:visa electron|visa|mastercard|amex|american express)\b[^\n,}]*(?:ending\s*\d{4})?/gi,
    '[CARD DETAILS REDACTED]'
  )

  text = text.replace(/\bending\s*\d{4}\b/gi, '[CARD DETAILS REDACTED]')

  return text
}

function getEvidenceSummary(message) {
  if (!message) return 'No log message available.'

  const text = sanitizeLogText(message).trim()

  const patterns = [
    /Simulated payment failure injected/i,
    /simulated payment authorization declined/i,
    /Can't access cart storage/i,
    /RedisConnectionException/i,
    /ConnectTimeout/i,
    /Connection refused/i,
    /Service unavailable/i,
    /Payment declined/i,
    /Out of stock/i,
    /Timeout/i,
  ]

  for (const pattern of patterns) {
    const match = text.match(pattern)
    if (match) return match[0]
  }

  if (/transaction processed/i.test(text)) {
    return 'Transaction processing event recorded; payment details hidden.'
  }

  if (/credit_card|card_number|cvv|PAYMENT DETAILS REDACTED/i.test(text)) {
    return 'Payment-related log recorded; sensitive details hidden.'
  }

  const lines = text
    .split('\n')
    .map(line => line.trim())
    .filter(Boolean)
    .filter(line => !line.startsWith('at '))
    .filter(line => !line.startsWith('node:'))
    .filter(line => !line.includes('ServerHttp2Stream'))
    .filter(line => !line.startsWith('{') && !line.startsWith("b'{"))

  const usefulLine = lines.find(
    line => !/amount\s*[:=]|currency_code|hostname|"pid"/i.test(line)
  )

  if (!usefulLine) {
    return 'Log event recorded; review sanitized evidence for details.'
  }

  return usefulLine.length > 180
    ? `${usefulLine.slice(0, 180)}…`
    : usefulLine
}

function getEvidenceExcerpt(message) {
  const excerpt = sanitizeLogText(message).trim()
  if (!excerpt) return 'No log message available.'
  return excerpt.length > 320 ? `${excerpt.slice(0, 320)}…` : excerpt
}

function formatEvidenceTime(value) {
  if (!value || value === 'time unavailable') {
    return 'Time unavailable'
  }

  return value
}

function formatTimestamp(timestamp, fallback) {
  if (!timestamp) return formatEvidenceTime(fallback)
  const date = new Date(timestamp)
  if (Number.isNaN(date.getTime())) return formatEvidenceTime(fallback || timestamp)
  return `${date.toLocaleString([], {
    dateStyle: 'medium',
    timeStyle: 'medium',
    timeZone: 'UTC',
  })} UTC`
}

function sourceLabel(item) {
  if (item.type === 'kubernetes_state') return 'Kubernetes readiness sample'
  const id = item.type === 'metric' ? item.metric_id : item.log_id
  if (id === null || id === undefined) return ''
  return `${item.type === 'metric' ? 'Metric' : 'Log'} #${id}`
}

function metricAmount(value, unit) {
  return value === null || value === undefined ? 'Unavailable' : `${value} ${unit}`
}


const BOUTIQUE_SERVICES = [
  { id: 'frontend', name: 'Frontend', role: 'API Gateway & UI', tier: 'Edge Gateway', deps: ['productcatalogservice', 'cartservice', 'checkoutservice', 'recommendationservice', 'currencyservice', 'shippingservice', 'adservice'] },
  { id: 'productcatalogservice', name: 'Product Catalog', role: 'Catalog & Search', tier: 'Core Services', deps: [] },
  { id: 'cartservice', name: 'Cart Service', role: 'Cart Storage & State', tier: 'Core Services', deps: ['redis-cart'] },
  { id: 'checkoutservice', name: 'Checkout Service', role: 'Order Processing', tier: 'Core Services', deps: ['paymentservice', 'cartservice', 'shippingservice', 'emailservice', 'currencyservice', 'productcatalogservice'] },
  { id: 'paymentservice', name: 'Payment Service', role: 'Payment Authorization', tier: 'Core Services', deps: [] },
  { id: 'redis-cart', name: 'Redis Cart', role: 'In-Memory Cache', tier: 'Data Layer', deps: [] },
  { id: 'recommendationservice', name: 'Recommendation Service', role: 'Product Recommendations', tier: 'Auxiliary Services', deps: ['productcatalogservice'] },
  { id: 'shippingservice', name: 'Shipping Service', role: 'Shipping Calculation', tier: 'Auxiliary Services', deps: [] },
  { id: 'currencyservice', name: 'Currency Service', role: 'Currency Conversion', tier: 'Auxiliary Services', deps: [] },
  { id: 'emailservice', name: 'Email Service', role: 'Order Notifications', tier: 'Auxiliary Services', deps: [] },
  { id: 'adservice', name: 'Ad Service', role: 'Ad Delivery', tier: 'Auxiliary Services', deps: [] },
  { id: 'loadgenerator', name: 'Load Generator', role: 'Traffic Simulation', tier: 'Traffic & Clients', deps: ['frontend'] },
]

function ServiceTopologyView({ incident }) {
  const suspected = incident.suspected_service?.toLowerCase()
  const affected = incident.affected_service?.toLowerCase()
  const evidenceServices = new Set(
    (incident.evidence ?? []).map((e) => e.service?.toLowerCase()).filter(Boolean)
  )

  const tiers = ['Traffic & Clients', 'Edge Gateway', 'Core Services', 'Data Layer', 'Auxiliary Services']

  return (
    <Panel title="Service Topology & Dependency Graph" subtitle="Online Boutique 12-Microservice Architecture">
      <div className="topology-legend">
        <span className="topology-legend__item"><span className="topology-dot topology-dot--suspected"></span> Suspected Root Cause</span>
        <span className="topology-legend__item"><span className="topology-dot topology-dot--affected"></span> Affected Symptom</span>
        <span className="topology-legend__item"><span className="topology-dot topology-dot--corroborated"></span> Corroborating Evidence</span>
        <span className="topology-legend__item"><span className="topology-dot topology-dot--healthy"></span> Nominal / Healthy</span>
      </div>

      <div className="topology-tiers">
        {tiers.map((tier) => {
          const tierServices = BOUTIQUE_SERVICES.filter((s) => s.tier === tier)
          return (
            <div key={tier} className="topology-tier">
              <h3 className="topology-tier__title">{tier}</h3>
              <div className="topology-tier__nodes">
                {tierServices.map((svc) => {
                  const isSuspected = suspected === svc.id
                  const isAffected = affected === svc.id
                  const isCorroborated = evidenceServices.has(svc.id) && !isSuspected && !isAffected
                  const nodeStatus = isSuspected
                    ? 'suspected'
                    : isAffected
                    ? 'affected'
                    : isCorroborated
                    ? 'corroborated'
                    : 'healthy'

                  const statusLabel = isSuspected
                    ? 'Root Cause'
                    : isAffected
                    ? 'Impacted'
                    : isCorroborated
                    ? 'Evidence'
                    : 'Healthy'

                  return (
                    <div key={svc.id} className={`topology-node topology-node--${nodeStatus}`}>
                      <div className="topology-node__header">
                        <span className={`topology-dot topology-dot--${nodeStatus}`}></span>
                        <strong>{svc.name}</strong>
                        <span className={`topology-badge topology-badge--${nodeStatus}`}>{statusLabel}</span>
                      </div>
                      <p className="topology-node__role">{svc.role}</p>
                      <small className="topology-node__meta"><code>{svc.id}</code></small>
                      {svc.deps.length > 0 && (
                        <div className="topology-node__deps">
                          <small>Calls: {svc.deps.join(', ')}</small>
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )
        })}
      </div>
    </Panel>
  )
}


export default function Investigation({
  incident,
  activeView,
  onViewChange,
}) {
  const [evidenceFilter, setEvidenceFilter] = useState('all')
  const [evidenceLimit, setEvidenceLimit] = useState(5)
  const [expandedEvidenceIndices, setExpandedEvidenceIndices] = useState(() => new Set())
  const [timelineLimit, setTimelineLimit] = useState(5)
  const [expandedTimelineIndices, setExpandedTimelineIndices] = useState(() => new Set())

  const isCandidate = typeof incident.incident_id === 'number' || /^\d+$/.test(String(incident.incident_id))
  const [liveExplanation, setLiveExplanation] = useState(() => incident.ai_explanation || incident.llm_explanation || null)
  const [explanationStatus, setExplanationStatus] = useState(() => incident.ai_explanation_status || null)

  useEffect(() => {
    setLiveExplanation(incident.ai_explanation || incident.llm_explanation || null)
    setExplanationStatus(incident.ai_explanation_status || null)
  }, [incident.incident_id, incident.ai_explanation, incident.llm_explanation, incident.ai_explanation_status])

  useEffect(() => {
    const hasAiExp = Boolean(liveExplanation || incident.ai_explanation || incident.llm_explanation)
    // Only poll when status is explicitly 'pending' and an explanation is not yet present
    const isPending = explanationStatus === 'pending' && !hasAiExp
    if (!isPending) return

    let active = true
    let pollCount = 0
    const maxPolls = 25 // Bounded polling (25 * 4s = 100s)

    const interval = setInterval(async () => {
      pollCount += 1
      if (pollCount > maxPolls) {
        if (active) setExplanationStatus('failed')
        clearInterval(interval)
        return
      }

      try {
        const updated = await getIncident(incident.incident_id)
        if (!active || !updated) return
        if (updated.ai_explanation) {
          setLiveExplanation(updated.ai_explanation)
          setExplanationStatus('completed')
          clearInterval(interval)
        } else if (updated.ai_explanation_status && updated.ai_explanation_status !== 'pending') {
          setExplanationStatus(updated.ai_explanation_status)
          clearInterval(interval)
        }
      } catch (err) {
        // Silently ignore background polling errors
      }
    }, 4000)

    return () => {
      active = false
      clearInterval(interval)
    }
  }, [incident.incident_id, liveExplanation, explanationStatus])

  const metrics = incident.metrics ?? []
  const timeline = incident.timeline ?? []
  const evidence = incident.evidence ?? []
  const causalChain = incident.causal_chain ?? []
  const trustFactors = incident.trust_factors ?? []
  const limitations = incident.investigation_limitations ?? []
  const trustScore = Number.isFinite(incident.trust_score)
    ? `${incident.trust_score}%`
    : 'Unavailable'

  const views = [
    ['overview', 'Overview'],
    ['evidence', 'Evidence'],
    ['metrics', 'Metrics'],
    ['timeline', 'Timeline'],
    ['topology', 'Service Topology'],
  ]

  return (
    <main className="investigation">
      <section className="incident-summary">
        <div>
          <p className="eyebrow">
            Selected incident · #{incident.incident_id}
          </p>

          <h1>{incident.affected_service} investigation</h1>

          <p className="subtle">
            Started{' '}
            {incident.started_at
              ? new Date(incident.started_at).toLocaleString([], {
                  dateStyle: 'medium',
                  timeStyle: 'short',
                })
              : 'time unavailable'}
            {' · Status: '}
            {incident.status || 'suspected'}
            {' · Last observed: '}
            {formatTimestamp(incident.latest_event_at, null)}
            {' · Recovery: '}
            <span className={`recovery-badge recovery-badge--${incident.recovery_state === 'verified' ? 'verified' : 'pending'}`}>
              {incident.recovery_state === 'verified' ? '✓ verified' : 'not verified'}
            </span>
          </p>
          {incident.recovery_details && (
            <p className="subtle" style={{ color: '#2d6a4f', marginTop: '2px' }}>
              ✓ {incident.recovery_details}
            </p>
          )}
          {incident.failure_type && incident.failure_type !== 'unclassified' && (
            <p className="subtle">Failure type: {incident.failure_type.replaceAll('_', ' ')}</p>
          )}
        </div>

        <SeverityBadge value={incident.severity} />
      </section>

      <section className="root-cause-card">
        <div>
          <p className="eyebrow">Suspected cause · not confirmed</p>

          <h2>{incident.root_cause || 'Under investigation'}</h2>

          <p>
            Affected service:{' '}
            <strong>{incident.affected_service}</strong>
            <span className="topology-badge topology-badge--affected" style={{ marginLeft: '8px' }}>Impacted Caller</span>
          </p>
          <p>
            Suspected root cause dependency:{' '}
            <strong>
              {incident.suspected_service || 'Undetermined from available evidence'}
            </strong>
            {incident.suspected_service && (
              <span className="topology-badge topology-badge--suspected" style={{ marginLeft: '8px' }}>Root Cause</span>
            )}
            {incident.suspected_service && ' · suspected, not confirmed'}
          </p>
        </div>

        <div className="confidence" aria-label={`RCA heuristic confidence: ${Math.round((incident.confidence ?? 0) * 100)}%`}>
          <span>
            {Math.round((incident.confidence ?? 0) * 100)}%
          </span>
          <small>RCA heuristic confidence</small>
        </div>
      </section>

      <nav className="view-tabs" aria-label="Incident data views">
        {views.map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => onViewChange(key)}
            className={activeView === key ? 'is-active' : ''}
          >
            {label}
          </button>
        ))}
      </nav>

      {activeView === 'overview' && (
        <>
          <div className="detail-grid">
            <Panel
              title="Causal chain"
              subtitle="Evidence-backed sequence"
              className="chain-panel"
            >
              {causalChain.length ? (
                <ol className="causal-chain">
                  {causalChain.map((step, index) => (
                    <li key={`${step}-${index}`}>
                      <span>{index + 1}</span>
                      {step}
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="empty-state">
                  No causal sequence established yet.
                </p>
              )}
            </Panel>

            <Panel
              title="Recommended action"
              subtitle="Next step"
              className="action-panel"
            >
              <p>
                {incident.recommended_action ||
                  'Review the available evidence.'}
              </p>
              <p className="note">Diagnostic guidance only; no resource-changing command was run.</p>

              <button type="button" className="action-button">
                Open runbook <span>↗</span>
              </button>
            </Panel>
          </div>

          <Panel
            title={`Evidence trust score · ${trustScore}`}
            subtitle={`Evidence quality · ${incident.trust_status || 'unavailable'} · not a probability`}
          >
            <div style={{ marginBottom: '10px' }}>
              <span className={`trust-badge trust-badge--${incident.trust_status === 'sufficient' ? 'sufficient' : 'insufficient'}`}>
                {incident.trust_status === 'sufficient' ? '✓ Sufficient Evidence (corroborated)' : '⚠ Insufficient Evidence (requires multiple source logs)'}
              </span>
            </div>
            <p className="note">
              {incident.trust_explanation ||
                'Evidence quality was not calculated for this incident.'}
            </p>
            {trustFactors.length ? (
              <div className="evidence-list">
                {trustFactors.map((factor, index) => (
                  <article className="evidence-item" key={`${factor.name}-${index}`}>
                    <strong>{factor.name} · {factor.points > 0 ? '+' : ''}{factor.points}</strong>
                    <p>{factor.detail}</p>
                  </article>
                ))}
              </div>
            ) : (
              <p className="empty-state">Evidence scoring details are unavailable.</p>
            )}
          </Panel>

          <Panel title="Investigation limitations" subtitle="What the evidence does not establish">
            {limitations.length ? (
              <ul>
                {limitations.map((item, index) => <li key={`${item}-${index}`}>{item}</li>)}
              </ul>
            ) : (
              <p className="empty-state">No additional limitations were reported.</p>
            )}
          </Panel>

          {liveExplanation ? (
            <Panel
              title="AI Explanation"
              subtitle="Interpretation, not evidence · Ollama (llama3.2:3b)"
            >
              <div style={{ display: 'inline-block', marginBottom: '8px', padding: '2px 8px', borderRadius: '4px', fontSize: '12px', background: '#e6f4ea', color: '#137333', fontWeight: 600 }}>
                ✓ Genuine LLM Synthesis
              </div>
              <p className="explanation" style={{ whiteSpace: 'pre-wrap' }}>
                {sanitizeLogText(liveExplanation)}
              </p>
              <p className="note">
                Synthesized from the observed evidence and causal scoring by LightRCA.
                The root-cause confidence is a heuristic estimate, not a guarantee of correctness.
              </p>
            </Panel>
          ) : explanationStatus === 'pending' ? (
            <Panel
              title="AI Explanation"
              subtitle="Background Inference in Progress"
            >
              <div style={{ padding: '12px', background: '#e8f0fe', borderRadius: '6px', color: '#1a73e8', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{ display: 'inline-block', width: '12px', height: '12px', border: '2px solid #1a73e8', borderTopColor: 'transparent', borderRadius: '50%' }} />
                <span>AI explanation is being generated... (Local CPU inference with llama3.2:3b typically takes ~25–30 seconds)</span>
              </div>
              <p className="note">
                Incident detection and rule-based RCA completed independently without blocking. The background worker is generating an in-depth narrative.
              </p>
              {incident.explanation && (
                <div style={{ marginTop: '12px', paddingTop: '12px', borderTop: '1px solid #e0e0e0' }}>
                  <p className="eyebrow" style={{ fontSize: '11px', color: '#5f6368', textTransform: 'uppercase', marginBottom: '4px' }}>Rule-based diagnostic finding:</p>
                  <p className="explanation subtle" style={{ fontSize: '13px' }}>{sanitizeLogText(incident.explanation)}</p>
                </div>
              )}
            </Panel>
          ) : explanationStatus === 'failed' ? (
            <Panel
              title="AI Explanation"
              subtitle="Generation Failed or Timed Out"
            >
              <div style={{ padding: '12px', background: '#fce8e6', borderRadius: '6px', color: '#c5221f', marginBottom: '12px' }}>
                <strong>AI explanation generation could not complete.</strong> Local Ollama inference timed out or was temporarily unreachable. Displaying deterministic rule finding below.
              </div>
              <p className="eyebrow" style={{ fontSize: '11px', color: '#5f6368', textTransform: 'uppercase', marginBottom: '4px' }}>Rule-based diagnostic finding:</p>
              <p className="explanation">
                {sanitizeLogText(incident.explanation || 'No rule-based explanation available.')}
              </p>
              <p className="note">
                Deterministic pattern-matching result; not generated by an LLM.
              </p>
            </Panel>
          ) : (
            <Panel
              title="Diagnostic Explanation"
              subtitle={isCandidate ? "Rule-based pattern matching (Candidate telemetry)" : "Rule-based pattern matching (LLM explanation unavailable)"}
            >
              <div style={{ marginBottom: '8px' }}>
                <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: '4px', fontSize: '12px', background: '#f1f3f4', color: '#5f6368', fontWeight: 600 }}>
                  Rule-based RCA
                </span>
                {isCandidate && (
                  <span style={{ display: 'inline-block', marginLeft: '8px', padding: '2px 8px', borderRadius: '4px', fontSize: '12px', background: '#e8f0fe', color: '#1a73e8', fontWeight: 500 }}>
                    Temporary Candidate Record
                  </span>
                )}
              </div>
              <p className="explanation">
                {sanitizeLogText(incident.explanation || 'An explanation is not available yet.')}
              </p>
              <p className="note">
                {isCandidate
                  ? "Rule-based analysis from observed telemetry. Explanations for temporary candidates are deterministic; persistent incident records receive asynchronous Ollama synthesis in Incident History."
                  : "Rule-based analysis from observed telemetry. No local LLM interpretation was generated for this record."}
              </p>
            </Panel>
          )}
        </>
      )}

      {activeView === 'evidence' && (() => {
        const counts = {
          all: evidence.length,
          log: evidence.filter(e => e.type === 'log' || (!e.type && e.message)).length,
          metric: evidence.filter(e => e.type === 'metric').length,
          kubernetes: evidence.filter(e => e.type === 'kubernetes_state').length,
        }

        const filtered = evidence.filter(item => {
          if (evidenceFilter === 'all') return true
          if (evidenceFilter === 'log') return item.type === 'log' || (!item.type && item.message)
          if (evidenceFilter === 'metric') return item.type === 'metric'
          if (evidenceFilter === 'kubernetes') return item.type === 'kubernetes_state'
          return true
        })

        const displayed = filtered.slice(0, evidenceLimit)

        const toggleEvidenceExpand = (idx) => {
          setExpandedEvidenceIndices(prev => {
            const next = new Set(prev)
            if (next.has(idx)) next.delete(idx)
            else next.add(idx)
            return next
          })
        }

        const toggleExpandAll = () => {
          if (expandedEvidenceIndices.size >= displayed.length && displayed.length > 0) {
            setExpandedEvidenceIndices(new Set())
          } else {
            setExpandedEvidenceIndices(new Set(displayed.map((_, i) => i)))
          }
        }

        return (
          <Panel
            title="Correlated evidence"
            subtitle={`${evidence.length} observations`}
          >
            {evidence.length > 0 && (
              <div className="evidence-filter-bar">
                <button
                  type="button"
                  className={`evidence-filter-pill ${evidenceFilter === 'all' ? 'is-active' : ''}`}
                  onClick={() => { setEvidenceFilter('all'); setEvidenceLimit(5) }}
                >
                  All <span className="pill-badge">{counts.all}</span>
                </button>
                <button
                  type="button"
                  className={`evidence-filter-pill ${evidenceFilter === 'log' ? 'is-active' : ''}`}
                  onClick={() => { setEvidenceFilter('log'); setEvidenceLimit(5) }}
                >
                  Logs <span className="pill-badge">{counts.log}</span>
                </button>
                <button
                  type="button"
                  className={`evidence-filter-pill ${evidenceFilter === 'metric' ? 'is-active' : ''}`}
                  onClick={() => { setEvidenceFilter('metric'); setEvidenceLimit(5) }}
                >
                  Metrics <span className="pill-badge">{counts.metric}</span>
                </button>
                {counts.kubernetes > 0 && (
                  <button
                    type="button"
                    className={`evidence-filter-pill ${evidenceFilter === 'kubernetes' ? 'is-active' : ''}`}
                    onClick={() => { setEvidenceFilter('kubernetes'); setEvidenceLimit(5) }}
                  >
                    K8s Readiness <span className="pill-badge">{counts.kubernetes}</span>
                  </button>
                )}
                <button
                  type="button"
                  className="action-button-mini action-button-mini--secondary"
                  style={{ marginLeft: 'auto' }}
                  onClick={toggleExpandAll}
                >
                  {expandedEvidenceIndices.size >= displayed.length && displayed.length > 0
                    ? 'Collapse visible'
                    : 'Expand visible'}
                </button>
              </div>
            )}

            <div className="evidence-list">
              {displayed.length ? (
                displayed.map((item, index) => {
                  const isExpanded = expandedEvidenceIndices.has(index)
                  const kind = item.type === 'kubernetes_state' ? 'kubernetes' : (item.type === 'metric' ? 'metric' : 'log')

                  return (
                    <article
                      className="evidence-item"
                      key={`${item.service}-${item.time}-${index}`}
                    >
                      <div className="evidence-compact-header">
                        <span
                          className={`dot dot--${String(
                            item.severity || 'info'
                          ).toLowerCase()}`}
                        />
                        <span className={`evidence-badge evidence-badge--${kind}`}>{kind}</span>
                        <strong>{item.service || 'Unknown service'}</strong>

                        {item.pod_name && <small className="subtle">Pod: {item.pod_name}</small>}

                        <time className="event-time" dateTime={item.timestamp || undefined}>
                          {formatTimestamp(item.timestamp, item.time)}
                        </time>

                        <button
                          type="button"
                          className={`action-button-mini ${isExpanded ? 'action-button-mini--secondary' : ''}`}
                          onClick={() => toggleEvidenceExpand(index)}
                          aria-expanded={isExpanded}
                        >
                          {isExpanded ? 'Hide details ▴' : 'View details ▾'}
                        </button>
                      </div>

                      {item.type === 'kubernetes_state' ? (
                        <p className="evidence-summary-text">
                          Deployment readiness: {item.ready_replicas} ready of {item.desired_replicas} desired replicas
                          {item.deployment_name ? ` · ${item.deployment_name}` : ''}
                        </p>
                      ) : (
                        <p className="evidence-summary-text">{getEvidenceSummary(item.message)}</p>
                      )}

                      {isExpanded && (
                        <div className="evidence-expand-tray">
                          {item.type !== 'kubernetes_state' && item.message && (
                            <p className="note">Sanitized excerpt: {getEvidenceExcerpt(item.message)}</p>
                          )}
                          {item.support_reason && <p className="note">Why it is included: {item.support_reason}</p>}
                          <p className="note">
                            {[
                              sourceLabel(item),
                              item.namespace && `Namespace ${item.namespace}`,
                              item.pod_name && `Pod ${item.pod_name}`,
                            ].filter(Boolean).join(' · ') || 'Source details unavailable.'}
                          </p>
                        </div>
                      )}
                    </article>
                  )
                })
              ) : (
                <p className="empty-state">
                  Evidence will appear as the backend provides it.
                </p>
              )}
            </div>

            {filtered.length > 0 && (
              <div className="evidence-footer-controls">
                <span className="evidence-footer-stats">
                  Showing 1–{displayed.length} of {filtered.length} observations
                  {evidenceFilter !== 'all' ? ` (filtered from ${evidence.length} total)` : ''}
                </span>
                <div className="evidence-footer-actions">
                  {evidenceLimit < filtered.length && (
                    <>
                      <button
                        type="button"
                        className="action-button-mini"
                        onClick={() => setEvidenceLimit(lim => Math.min(lim + 10, filtered.length))}
                      >
                        Load 10 more
                      </button>
                      <button
                        type="button"
                        className="action-button-mini action-button-mini--secondary"
                        onClick={() => setEvidenceLimit(filtered.length)}
                      >
                        Show all ({filtered.length})
                      </button>
                    </>
                  )}
                  {evidenceLimit > 5 && (
                    <button
                      type="button"
                      className="action-button-mini action-button-mini--secondary"
                      onClick={() => setEvidenceLimit(5)}
                    >
                      Show fewer (5)
                    </button>
                  )}
                </div>
              </div>
            )}
          </Panel>
        )
      })()}

      {activeView === 'metrics' && (
        <Panel title="Observed metrics" subtitle="Incident window">
          <div className="metric-grid">
            {metrics.length ? (
              metrics.map((metric, index) => (
                <div
                  className="metric-card"
                  key={`${metric.label}-${index}`}
                >
                  <span>{metric.label}</span>
                  <strong>{metric.value}</strong>

                  <small className={`metric-${metric.level}`}>
                    {metric.trend || 'Observed sample'} during incident
                  </small>
                  <small>
                    {formatTimestamp(metric.timestamp, null)}
                    {' · '}{sourceLabel({ type: 'metric', metric_id: metric.metric_id ?? metric.id }) || 'Metric source unavailable'}
                  </small>
                  <small>
                    {metric.service_name || incident.affected_service || 'Service unavailable'}
                    {metric.namespace ? ` · ${metric.namespace}` : ''}
                    {metric.pod_name ? ` · Pod ${metric.pod_name}` : ''}
                  </small>
                  {(metric.cpu_usage !== undefined || metric.memory_usage !== undefined) && (
                    <small>
                      CPU {metricAmount(metric.cpu_usage, 'millicores')}
                      {' · '}Memory {metricAmount(metric.memory_usage, 'bytes')}
                    </small>
                  )}
                </div>
              ))
            ) : (
              <p className="empty-state">
                No metrics are associated with this incident yet.
              </p>
            )}
          </div>
        </Panel>
      )}

      {activeView === 'timeline' && (() => {
        const displayedTimeline = timeline.slice(0, timelineLimit)

        const toggleTimelineExpand = (idx) => {
          setExpandedTimelineIndices(prev => {
            const next = new Set(prev)
            if (next.has(idx)) next.delete(idx)
            else next.add(idx)
            return next
          })
        }

        return (
          <Panel
            title="Timeline"
            subtitle="Before and after the symptom"
          >
            {timeline.length > 0 && (
              <div className="timeline-milestone-ribbon">
                <span className="timeline-milestone-chip">
                  Total timeline events: <strong>{timeline.length}</strong>
                </span>
                <span className="timeline-milestone-chip">
                  Services involved: <strong>{new Set(timeline.map(t => t.service).filter(Boolean)).size}</strong>
                </span>
              </div>
            )}

            <div className="timeline">
              {displayedTimeline.length ? (
                displayedTimeline.map((event, index) => {
                  const isExpanded = expandedTimelineIndices.has(index)
                  return (
                    <div
                      className="timeline-event"
                      key={`${event.time}-${event.event}-${index}`}
                    >
                      <span
                        className={`timeline-pin timeline-pin--${
                          event.kind || 'warning'
                        }`}
                      />

                      <time dateTime={event.timestamp || undefined}>
                        {formatTimestamp(event.timestamp, event.time)}
                      </time>

                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
                          <strong>{getEvidenceSummary(event.event)}</strong>
                          <button
                            type="button"
                            className="action-button-mini action-button-mini--secondary"
                            style={{ padding: '2px 8px', fontSize: '9px' }}
                            onClick={() => toggleTimelineExpand(index)}
                            aria-expanded={isExpanded}
                          >
                            {isExpanded ? 'Hide ▴' : 'Details ▾'}
                          </button>
                        </div>
                        <p>
                          {event.service || 'Service unavailable'}
                          {event.log_id !== null && event.log_id !== undefined && ` · Log #${event.log_id}`}
                          {event.metric_id !== null && event.metric_id !== undefined && ` · Metric #${event.metric_id}`}
                        </p>
                        {isExpanded && event.event && (
                          <div className="timeline-metadata-drawer" style={{ marginTop: '6px' }}>
                            <p style={{ margin: 0, font: '11px DM Mono, monospace', color: '#556c6d' }}>{event.event}</p>
                          </div>
                        )}
                      </div>
                    </div>
                  )
                })
              ) : (
                <p className="empty-state">
                  Timeline events will appear as data becomes available.
                </p>
              )}
            </div>

            {timeline.length > 0 && (
              <div className="evidence-footer-controls">
                <span className="evidence-footer-stats">
                  Showing 1–{displayedTimeline.length} of {timeline.length} events
                </span>
                <div className="evidence-footer-actions">
                  {timelineLimit < timeline.length && (
                    <>
                      <button
                        type="button"
                        className="action-button-mini"
                        onClick={() => setTimelineLimit(lim => Math.min(lim + 10, timeline.length))}
                      >
                        Load 10 more
                      </button>
                      <button
                        type="button"
                        className="action-button-mini action-button-mini--secondary"
                        onClick={() => setTimelineLimit(timeline.length)}
                      >
                        Show all ({timeline.length})
                      </button>
                    </>
                  )}
                  {timelineLimit > 5 && (
                    <button
                      type="button"
                      className="action-button-mini action-button-mini--secondary"
                      onClick={() => setTimelineLimit(5)}
                    >
                      Show fewer (5)
                    </button>
                  )}
                </div>
              </div>
            )}
          </Panel>
        )
      })()}

      {activeView === 'topology' && (
        <ServiceTopologyView incident={incident} />
      )}
    </main>
  )
}
