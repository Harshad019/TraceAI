import assert from 'node:assert/strict'
import test from 'node:test'
import {
  findIncident,
  isLatestRefresh,
  reconcileIncidentRefresh,
} from './incidentSelection.js'

const fullIncident = {
  incident_id: 124,
  root_cause: 'Possible checkout failure',
  confidence: 0.65,
  evidence: [{ type: 'log', log_id: 7 }],
  metrics: [{ metric_id: 8, cpu_usage: 12, memory_usage: 256 }],
  timeline: [{ log_id: 7, event: 'request failed' }],
}

test('selecting uses the complete list object for RCA, evidence, metrics, and timeline', () => {
  const selected = findIncident([fullIncident], 124)

  assert.equal(selected, fullIncident)
  assert.equal(selected.root_cause, 'Possible checkout failure')
  assert.deepEqual(selected.evidence, fullIncident.evidence)
  assert.deepEqual(selected.metrics, fullIncident.metrics)
  assert.deepEqual(selected.timeline, fullIncident.timeline)
})

test('refresh retains the selected incident from the new list response', () => {
  const updatedIncident = { ...fullIncident, confidence: 0.7 }
  const selection = reconcileIncidentRefresh([updatedIncident], '124')

  assert.equal(selection.selected, updatedIncident)
  assert.equal(selection.selectedId, 124)
  assert.equal(selection.message, '')
})

test('refresh clears a selected incident that disappeared and provides a notice', () => {
  const selection = reconcileIncidentRefresh([], 124)

  assert.equal(selection.selected, null)
  assert.equal(selection.selectedId, null)
  assert.match(selection.message, /no longer in the current candidate window/i)
})

test('initial refresh selects the first current candidate', () => {
  const selection = reconcileIncidentRefresh([fullIncident], null)

  assert.equal(selection.selected, fullIncident)
  assert.equal(selection.selectedId, 124)
})

test('an older asynchronous refresh response is rejected', () => {
  assert.equal(isLatestRefresh(1, 2), false)
  assert.equal(isLatestRefresh(2, 2), true)
})
