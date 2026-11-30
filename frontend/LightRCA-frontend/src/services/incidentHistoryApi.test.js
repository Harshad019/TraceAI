import test from 'node:test'
import assert from 'node:assert/strict'
import {
  getPersistedIncidents,
  getPersistedIncident,
  getPersistedIncidentHistory,
  getPersistedIncidentEvidence,
  getPersistedIncidentFailureRuns,
} from './api.js'

const incidentId = '6c820dc2-3a23-4c41-8e47-29042bcc48b3'

async function withFetch(handler, run) {
  const original = globalThis.fetch
  globalThis.fetch = handler
  try { await run() } finally { globalThis.fetch = original }
}

test('persisted incident list encodes supported filters, cursor and page size', async () => {
  await withFetch(async (url) => {
    assert.equal(String(url), 'https://localhost:8000/incident-history?status=active&service=product+catalog&namespace=demo+ns&since=2026-10-01T00%3A00%3A00.000Z&limit=20&cursor=next%2Ftoken')
    return new Response(JSON.stringify({ items: [{ incident_id: incidentId }], next_cursor: null }), { status: 200 })
  }, async () => {
    const result = await getPersistedIncidents({ status: 'active', service: ' product catalog ', namespace: 'demo ns', since: '2026-10-01T00:00:00.000Z', limit: 20, cursor: 'next/token' })
    assert.equal(result.items[0].incident_id, incidentId)
    assert.equal(result.next_cursor, null)
  })
})

test('persisted detail, timeline, evidence and run associations use UUID routes', async () => {
  const paths = []
  await withFetch(async (url) => {
    paths.push(new URL(String(url)).pathname)
    return new Response('{}', { status: 200 })
  }, async () => {
    await getPersistedIncident(incidentId)
    await getPersistedIncidentHistory(incidentId)
    await getPersistedIncidentEvidence(incidentId)
    await getPersistedIncidentFailureRuns(incidentId)
  })
  assert.deepEqual(paths, [
    `/incidents/${incidentId}`,
    `/incidents/${incidentId}/history`,
    `/incidents/${incidentId}/evidence`,
    `/incidents/${incidentId}/failure-injection-runs`,
  ])
})

test('UUID endpoints reject integer candidate IDs before making a request', () => {
  assert.throws(() => getPersistedIncident(123), /UUID incident ID/)
  assert.throws(() => getPersistedIncidentHistory('17'), /UUID incident ID/)
})

test('history API surfaces disabled response status without fallback to candidates', async () => {
  await withFetch(async (url) => {
    assert.match(String(url), /\/incident-history\?/)
    return new Response(JSON.stringify({ detail: 'Persistent incident lifecycle is disabled.' }), { status: 503 })
  }, async () => {
    await assert.rejects(getPersistedIncidents(), (error) => error.status === 503 && /disabled/.test(error.message))
  })
})
