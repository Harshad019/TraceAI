export function findIncident(incidents, id) {
  return incidents.find((incident) => String(incident.incident_id) === String(id)) ?? null
}

export function reconcileIncidentRefresh(incidents, selectedId) {
  if (selectedId !== null && selectedId !== undefined) {
    const selected = findIncident(incidents, selectedId)
    return selected
      ? { selected, selectedId: selected.incident_id, message: '' }
      : {
          selected: null,
          selectedId: null,
          message: 'The selected incident is no longer in the current candidate window.',
        }
  }

  const selected = incidents[0] ?? null
  return {
    selected,
    selectedId: selected?.incident_id ?? null,
    message: '',
  }
}

export function isLatestRefresh(requestId, latestRequestId) {
  return requestId === latestRequestId
}
