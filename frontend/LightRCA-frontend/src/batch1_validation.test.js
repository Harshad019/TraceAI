import test, { after } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const vite = await createServer({
  configFile: false,
  root: process.cwd(),
  server: { middlewareMode: true },
  appType: 'custom'
})

const { default: FailureInjectionCenter } = await vite.ssrLoadModule('/src/components/FailureInjectionCenter.jsx')
const { default: Investigation } = await vite.ssrLoadModule('/src/components/Investigation.jsx')

after(() => vite.close())

test('FIX 1: Failure Injection Center renders all six scenarios including Currency', () => {
  const html = renderToStaticMarkup(React.createElement(FailureInjectionCenter, {}))
  
  // All 6 scenario names
  assert.match(html, /ProductCatalog/, 'ProductCatalog must be present')
  assert.match(html, /Cart/, 'Cart must be present')
  assert.match(html, /Checkout/, 'Checkout must be present')
  assert.match(html, /Payment/, 'Payment must be present')
  assert.match(html, /Recommendation/, 'Recommendation must be present')
  assert.match(html, /Currency/, 'Currency must be present')

  // Target services
  assert.match(html, /productcatalogservice/)
  assert.match(html, /cartservice/)
  assert.match(html, /checkoutservice/)
  assert.match(html, /paymentservice/)
  assert.match(html, /recommendationservice/)
  assert.match(html, /currencyservice/, 'currencyservice target must be mapped')
})

test('FIX 2: Confidence score renders correctly for 35%, 50%, 75%, 85%, 95%', () => {
  const scores = [0.35, 0.50, 0.75, 0.85, 0.95]
  for (const score of scores) {
    const pct = Math.round(score * 100)
    const html = renderToStaticMarkup(React.createElement(Investigation, {
      incident: {
        incident_id: 1,
        affected_service: 'frontend',
        suspected_service: 'paymentservice',
        confidence: score,
        status: 'suspected',
        root_cause: 'paymentservice latency',
        explanation: 'Payment call timed out.',
        causal_chain: ['Step 1'],
        evidence: [],
        metrics: [],
        timeline: []
      },
      activeView: 'overview',
      onViewChange: () => {}
    }))
    assert.match(html, new RegExp(`${pct}%`), `Expected ${pct}% in confidence badge`)
    assert.match(html, /RCA heuristic confidence/, 'Expected confidence label')
  }
})

test('FIX 3: Temporary candidate does NOT show permanent loading spinner', () => {
  const html = renderToStaticMarkup(React.createElement(Investigation, {
    incident: {
      incident_id: 101, // Integer candidate ID
      affected_service: 'frontend',
      suspected_service: 'cartservice',
      confidence: 0.75,
      status: 'suspected',
      root_cause: 'cartservice outage',
      explanation: 'Connection refused to cartservice:8080',
      causal_chain: ['Cart storage call failed'],
      evidence: [],
      metrics: [],
      timeline: []
    },
    activeView: 'overview',
    onViewChange: () => {}
  }))

  // Must NOT show generating spinner
  assert.doesNotMatch(html, /AI explanation is being generated\.\.\./, 'Candidate must not show loading spinner')
  assert.doesNotMatch(html, /Background Inference in Progress/)

  // Must show Rule-based RCA finding cleanly
  assert.match(html, /Diagnostic Explanation/)
  assert.match(html, /Rule-based RCA/)
  assert.match(html, /Temporary Candidate Record/)
  assert.match(html, /Connection refused to cartservice:8080/)
})

test('FIX 3: Incident with pending explanation renders generating state', () => {
  const html = renderToStaticMarkup(React.createElement(Investigation, {
    incident: {
      incident_id: 'a71a6264-37dd-4183-a7c4-03dae9c02e9f',
      affected_service: 'frontend',
      suspected_service: 'checkoutservice',
      confidence: 0.85,
      status: 'detected',
      ai_explanation_status: 'pending',
      explanation: 'Rule finding',
      causal_chain: [],
      evidence: [],
      metrics: [],
      timeline: []
    },
    activeView: 'overview',
    onViewChange: () => {}
  }))

  assert.match(html, /Background Inference in Progress/)
  assert.match(html, /AI explanation is being generated\.\.\./)
})

test('FIX 3: Incident with available genuine LLM explanation renders synthesis panel', () => {
  const html = renderToStaticMarkup(React.createElement(Investigation, {
    incident: {
      incident_id: 'c0dd667b-b946-4959-97e4-b8792a884af4',
      affected_service: 'frontend',
      suspected_service: 'cartservice',
      confidence: 0.75,
      status: 'detected',
      ai_explanation: 'Based on cluster telemetry, cartservice failed due to redis connection exhaustion.',
      ai_explanation_status: 'completed',
      explanation: 'Rule finding',
      causal_chain: [],
      evidence: [],
      metrics: [],
      timeline: []
    },
    activeView: 'overview',
    onViewChange: () => {}
  }))

  assert.match(html, /Genuine LLM Synthesis/)
  assert.match(html, /redis connection exhaustion/)
  assert.doesNotMatch(html, /AI explanation is being generated\.\.\./)
})

test('FIX 3: Incident with failed LLM explanation renders failure panel with fallback', () => {
  const html = renderToStaticMarkup(React.createElement(Investigation, {
    incident: {
      incident_id: '60b29670-bac3-4b01-93d1-2fd42fbbab8f',
      affected_service: 'frontend',
      suspected_service: 'productcatalogservice',
      confidence: 0.593,
      status: 'detected',
      ai_explanation_status: 'failed',
      explanation: 'ProductCatalog readiness below replica threshold.',
      causal_chain: [],
      evidence: [],
      metrics: [],
      timeline: []
    },
    activeView: 'overview',
    onViewChange: () => {}
  }))

  assert.match(html, /Generation Failed or Timed Out/)
  assert.match(html, /Local Ollama inference timed out/)
  assert.match(html, /ProductCatalog readiness below replica threshold\./)
})
