import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const vite = await createServer({ configFile: false, root: process.cwd(), server: { middlewareMode: true }, appType: 'custom' })
const { default: IncidentHistory, HistoryIncidentDetail, getIncidentHistoryErrorMessage } = await vite.ssrLoadModule('/src/components/IncidentHistory.jsx')
after(() => vite.close())

test('mock mode explains that persistent history is separate from live demo data', () => {
  const html = renderToStaticMarkup(React.createElement(IncidentHistory, { mockMode: true }))
  assert.match(html, /Persistent history is not included in mock data/)
  assert.match(html, /VITE_USE_MOCK_DATA=false/)
  assert.doesNotMatch(html, /Loading incident history/)
})

test('historical detail renders stored timeline, evidence and noncausal run association safely', () => {
  const html = renderToStaticMarkup(React.createElement(HistoryIncidentDetail, {
    incident: {
      incident_id: '6c820dc2-3a23-4c41-8e47-29042bcc48b3', affected_service: 'productcatalogservice',
      status: 'investigating', confidence: 0.7, trust_score: 79, trust_status: 'insufficient',
      root_cause_hypothesis: 'Product Catalog request failed',
    },
    events: [{ event_id: 'e1', event_type: 'status_changed', from_status: 'detected', to_status: 'investigating', actor: 'operator', occurred_at: '2026-10-28T04:00:00Z', details: { note: '<script>not markup</script>' } }],
    evidence: [{ evidence_id: 'ev1', source_kind: 'log', source_record_id: 42, observed_at: '2026-10-28T04:01:00Z', service_name: 'frontend', namespace: 'default', snapshot: { status: 500 } }],
    runs: [{ run_id: 'run-1', link_kind: 'experiment', linked_by: 'operator', causation_claim: false }],
    errors: {}, loading: false, error: '', onRetry: () => {},
  }))
  assert.match(html, /Incident timeline/)
  assert.match(html, /Evidence snapshots/)
  assert.match(html, /Evidence ID: ev1/)
  assert.match(html, /An association between an incident and a failure-injection run does not establish causation/)
  assert.match(html, /Read-only in this browser/)
  assert.match(html, /not a calibrated probability/)
  assert.match(html, /&lt;script&gt;not markup&lt;\/script&gt;/)
  assert.doesNotMatch(html, /<script>not markup<\/script>/)
})

test('missing confidence and trust data are shown as unavailable, never as zero', () => {
  const html = renderToStaticMarkup(React.createElement(HistoryIncidentDetail, {
    incident: { incident_id: '6c820dc2-3a23-4c41-8e47-29042bcc48b3', affected_service: 'cartservice', confidence: null, trust_score: null },
    events: [], evidence: [], runs: [], errors: {}, loading: false, error: '', onRetry: () => {},
  }))
  assert.match(html, /RCA confidence<\/dt><dd>Unavailable/)
  assert.match(html, /Evidence quality<\/dt><dd>Unavailable/)
})

test('history reports session expiry, missing permission, and unavailable storage distinctly', () => {
  assert.match(getIncidentHistoryErrorMessage({ status: 401 }), /session expired or was revoked/)
  assert.match(getIncidentHistoryErrorMessage({ status: 403 }), /does not have permission/)
  assert.match(getIncidentHistoryErrorMessage({ status: 503, message: 'storage unavailable' }), /unavailable or disabled.*storage unavailable/)
})

test('non-mock incident history renders all status filter option and preserved options', () => {
  const html = renderToStaticMarkup(React.createElement(IncidentHistory, { mockMode: false }))
  assert.match(html, /<option value="all">All statuses<\/option>/)
  assert.match(html, /<option value="active"[^>]*>Active \(detected \+ investigating\)<\/option>/)
  assert.match(html, /<option value="detected">Detected<\/option>/)
  assert.match(html, /<option value="investigating">Investigating<\/option>/)
  assert.match(html, /<option value="resolved">Resolved<\/option>/)
  assert.match(html, /Results are ordered by newest first \(created_at\)/)
})

test('non-mock incident history renders all status filter option and preserved options', () => {
  const html = renderToStaticMarkup(React.createElement(IncidentHistory, { mockMode: false }))
  assert.match(html, /<option value="all">All statuses<\/option>/)
  assert.match(html, /<option value="active">Active \(detected \+ investigating\)<\/option>/)
  assert.match(html, /<option value="detected">Detected<\/option>/)
  assert.match(html, /<option value="investigating">Investigating<\/option>/)
  assert.match(html, /<option value="resolved">Resolved<\/option>/)
  assert.match(html, /Results are ordered by newest first \(created_at\)/)
})

test('non-mock incident history renders all status filter option and preserved options', () => {
  const html = renderToStaticMarkup(React.createElement(IncidentHistory, { mockMode: false }))
  assert.match(html, /<option value="all">All statuses<\/option>/)
  assert.match(html, /<option value="active">Active \(detected \+ investigating\)<\/option>/)
  assert.match(html, /<option value="detected">Detected<\/option>/)
  assert.match(html, /<option value="investigating">Investigating<\/option>/)
  assert.match(html, /<option value="resolved">Resolved<\/option>/)
  assert.match(html, /Results are ordered by newest first \(created_at\)/)
})
