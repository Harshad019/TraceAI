import SeverityBadge from './SeverityBadge'

function timeAgo(timestamp) {
  const time = new Date(timestamp).getTime()
  if (!Number.isFinite(time)) return 'Time unavailable'
  const minutes = Math.max(0, Math.round((Date.now() - time) / 60000))
  if (minutes === 0) return 'Just now'
  return minutes < 60 ? `${minutes}m ago` : `${Math.round(minutes / 60)}h ago`
}

export default function IncidentList({ incidents, selectedId, onSelect }) {
  return <aside className="incident-list panel">
    <div className="panel-heading"><div><p className="eyebrow">Incident queue</p><h2>Current candidates</h2></div><span className="count">{incidents.length}</span></div>
    <div className="incident-scroll">
      {incidents.length === 0 && <p className="empty-state">No current incident candidates.</p>}
      {incidents.map((incident) => <button type="button" key={incident.incident_id} className={`incident-row ${selectedId === incident.incident_id ? 'is-selected' : ''}`} onClick={() => onSelect(incident.incident_id)}>
        <div className="incident-row__top"><span>#{incident.incident_id}</span><SeverityBadge value={incident.severity} /></div>
        <strong>{incident.affected_service}</strong><span className="incident-cause">↳ {incident.root_cause}</span>
        <div className="incident-row__bottom"><span>{timeAgo(incident.started_at)}</span><span>{Math.round(incident.confidence * 100)}% confidence</span></div>
      </button>)}
    </div>
  </aside>
}
