export function getScenarioPreflight(readiness, scenario) {
  return readiness?.scenarios?.find((item) => item.scenario === scenario) ?? null
}

export function selectTrackedRun(runId, runStatus, generalStatus, history = []) {
  if (runId) {
    const run = runStatus?.run ?? runStatus?.active ?? runStatus?.latest_run
    return run?.run_id === runId ? run : null
  }
  return generalStatus?.active ?? generalStatus?.latest_run ?? history[0] ?? null
}

export function canConfirmExperiment({ scenarioReady, duration, acknowledged }) {
  return Boolean(
    scenarioReady && acknowledged && Number.isInteger(Number(duration))
    && Number(duration) >= 60 && Number(duration) <= 180,
  )
}

export function getRunPresentation(run, now = Date.now(), requiresOperatorReconciliation = false) {
  if (!run) return { state: 'idle', elapsedSeconds: null, recovery: 'not started' }
  if (requiresOperatorReconciliation || run.requires_operator_reconciliation) {
    return {
      state: 'operator_reconciliation_required',
      elapsedSeconds: null,
      recovery: run.recovery_status || 'operator reconciliation required',
    }
  }
  const terminalStates = new Set([
    'completed', 'failed', 'not_verified', 'operator_reconciliation_required',
  ])
  if (run.process_ended_at && !terminalStates.has(run.execution_status)) {
    return {
      state: 'outcome_verification',
      elapsedSeconds: null,
      recovery: run.recovery_status || 'verification pending',
    }
  }
  if (!terminalStates.has(run.execution_status)) {
    const started = new Date(run.started_at).getTime()
    return {
      state: run.execution_status || 'running',
      elapsedSeconds: Number.isFinite(started) ? Math.max(0, Math.floor((now - started) / 1000)) : 0,
      recovery: run.recovery_status || 'pending',
    }
  }
  return {
    state: run.execution_status || run.execution_outcome,
    elapsedSeconds: null,
    recovery: run.recovery_status || 'not_verified',
  }
}
