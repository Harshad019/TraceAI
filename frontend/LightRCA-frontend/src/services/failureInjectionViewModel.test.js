import assert from 'node:assert/strict'
import test from 'node:test'
import {
  canConfirmExperiment,
  getRunPresentation,
  getScenarioPreflight,
  selectTrackedRun,
} from './failureInjectionViewModel.js'

const readiness = {
  scenarios: [{ scenario: 'Cart', available: true, preflight_status: 'READY' }],
}

test('preflight status exposes whether a scenario is available', () => {
  assert.equal(getScenarioPreflight(readiness, 'Cart').available, true)
  assert.equal(getScenarioPreflight(readiness, 'Checkout'), null)
})

test('confirmation requires readiness, acknowledgement, and a bounded duration', () => {
  assert.equal(canConfirmExperiment({ scenarioReady: true, acknowledged: true, duration: 90 }), true)
  assert.equal(canConfirmExperiment({ scenarioReady: false, acknowledged: true, duration: 90 }), false)
  assert.equal(canConfirmExperiment({ scenarioReady: true, acknowledged: false, duration: 90 }), false)
  assert.equal(canConfirmExperiment({ scenarioReady: true, acknowledged: true, duration: 181 }), false)
})

test('active run displays elapsed time and pending recovery state', () => {
  const view = getRunPresentation({
    execution_status: 'running', started_at: '2026-01-01T00:00:00Z',
    duration_seconds: 90, recovery_status: 'pending',
  }, Date.parse('2026-01-01T00:00:30Z'))
  assert.equal(view.elapsedSeconds, 30)
  assert.equal(view.recovery, 'pending')
})

test('exited runner is shown as outcome verification, not running', () => {
  const view = getRunPresentation({
    execution_status: 'running', started_at: '2026-01-01T00:00:00Z',
    process_started_at: '2026-01-01T00:00:53Z', process_ended_at: '2026-01-01T00:00:54Z',
    recovery_status: 'pending',
  }, Date.parse('2026-01-01T00:00:55Z'))
  assert.equal(view.state, 'outcome_verification')
  assert.equal(view.elapsedSeconds, null)
  assert.equal(view.recovery, 'pending')
})

test('dead stale run stops its timer and requires explicit reconciliation', () => {
  const view = getRunPresentation({
    execution_status: 'running', started_at: '2026-01-01T00:00:00Z',
    process_launched: false, recovery_status: 'pending',
  }, Date.parse('2026-01-01T00:01:00Z'), true)
  assert.equal(view.state, 'operator_reconciliation_required')
  assert.equal(view.elapsedSeconds, null)
})

test('completed run displays execution and recovery outcomes separately', () => {
  const view = getRunPresentation({
    execution_status: 'completed', execution_outcome: 'completed',
    recovery_status: 'verified', duration_seconds: 90,
  })
  assert.equal(view.state, 'completed')
  assert.equal(view.recovery, 'verified')
})

test('tracked run selection never substitutes another process latest run', () => {
  const requested = { run_id: 'run-started-by-this-request', execution_status: 'running' }
  const other = { run_id: 'unrelated-older-completion', execution_status: 'completed' }
  assert.equal(
    selectTrackedRun(requested.run_id, { run: requested }, { latest_run: other }, [other]),
    requested,
  )
  assert.equal(selectTrackedRun(requested.run_id, { run: other }, { latest_run: other }, [other]), null)
})

test('operator reconciliation is terminal and does not appear as a running timer', () => {
  const view = getRunPresentation({
    run_id: 'uncertain', execution_status: 'operator_reconciliation_required',
    started_at: '2026-01-01T00:00:00Z', recovery_status: 'operator_reconciliation_required',
  }, Date.parse('2026-01-01T00:00:05Z'))
  assert.equal(view.state, 'operator_reconciliation_required')
  assert.equal(view.elapsedSeconds, null)
})
