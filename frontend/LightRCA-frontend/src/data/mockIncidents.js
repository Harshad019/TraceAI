export const mockIncidents = [
  {
    incident_id: 1917, severity: 'warning', status: 'active',
    affected_service: 'frontend', root_cause: 'recommendationservice', confidence: 0.91,
    started_at: '2026-10-11T09:42:00Z',
    causal_chain: ['recommendationservice became unavailable', 'frontend recommendation request failed', 'user-facing recommendations were degraded'],
    explanation: 'The recommendation service is the most probable root cause. Connection failures began there before the frontend started reporting recommendation errors. The evidence is consistent across the incident window.',
    recommended_action: 'Check recommendationservice pod availability, recent deployments, and its dependency health. Restore the replica if it was scaled down.',
    evidence: [
      { type: 'log', service: 'recommendationservice', severity: 'error', time: '09:41:52', message: 'grpc server unavailable: connection refused' },
      { type: 'log', service: 'frontend', severity: 'warning', time: '09:42:04', message: 'failed to get product recommendations' },
      { type: 'metric', service: 'recommendationservice', severity: 'critical', time: '09:42:12', message: 'Ready replicas dropped from 1 to 0' }
    ],
    metrics: [
      { label: 'Error rate', value: '18.4%', trend: '+17.8%', level: 'high' },
      { label: 'p95 latency', value: '2.8 s', trend: '+2.1 s', level: 'high' },
      { label: 'Ready replicas', value: '0 / 1', trend: '−1', level: 'critical' }
    ],
    timeline: [
      { time: '09:41:52', service: 'recommendationservice', event: 'Service becomes unreachable', kind: 'critical' },
      { time: '09:42:04', service: 'frontend', event: 'Recommendation request fails', kind: 'warning' },
      { time: '09:42:12', service: 'kubernetes', event: 'No ready recommendationservice replicas', kind: 'critical' },
      { time: '09:43:18', service: 'frontend', event: 'User-facing degradation detected', kind: 'warning' }
    ]
  },
  { incident_id: 1916, severity: 'critical', status: 'active', affected_service: 'checkoutservice', root_cause: 'paymentservice', confidence: 0.87, started_at: '2026-10-11T08:20:00Z', causal_chain: ['paymentservice response latency increased', 'checkout payment call timed out', 'checkout requests failed'], explanation: 'Payment requests timed out before checkout failures appeared.', recommended_action: 'Inspect paymentservice latency and downstream provider connectivity.', evidence: [] },
  { incident_id: 1915, severity: 'info', status: 'resolved', affected_service: 'productcatalogservice', root_cause: 'productcatalogservice', confidence: 0.76, started_at: '2026-10-11T06:15:00Z', causal_chain: [], explanation: 'A short-lived catalog cache miss spike was observed.', recommended_action: 'No action required; continue monitoring.', evidence: [] },
  { incident_id: 1914, severity: 'warning', status: 'resolved', affected_service: 'cartservice', root_cause: 'redis-cart', confidence: 0.83, started_at: '2026-10-10T18:46:00Z', causal_chain: [], explanation: 'Redis connection resets correlated with cart errors.', recommended_action: 'Review Redis resource pressure and connection limits.', evidence: [] }
]
