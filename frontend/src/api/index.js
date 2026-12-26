const BASE_URL = ''

async function request(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options
  })
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const data = await res.json()
      msg = data.detail || msg
    } catch {
      // ignore json parse failure
    }
    throw new Error(msg)
  }
  return res.json()
}

export function fetchDefaultConfig() {
  return request('/api/config')
}

export function fetchCases(params = {}) {
  const qs = new URLSearchParams()
  if (params.suite) qs.set('suite', params.suite)
  if (params.level) qs.set('level', params.level)
  if (params.protocol) qs.set('protocol', params.protocol)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return request(`/api/cases${suffix}`)
}

export function createRun(payload) {
  return request('/api/runs', {
    method: 'POST',
    body: JSON.stringify(payload)
  })
}

export function fetchRuns(limit = 50) {
  return request(`/api/runs?limit=${limit}`)
}

export function fetchRunDetail(runId) {
  return request(`/api/runs/${encodeURIComponent(runId)}`)
}

export function getPcapDownloadUrl(runId, caseId) {
  return `/api/runs/${encodeURIComponent(runId)}/pcap/${encodeURIComponent(caseId)}`
}

export function openLogWebSocket(runId, onMessage, onClose) {
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
  const ws = new WebSocket(`${proto}://${window.location.host}/ws/logs/${encodeURIComponent(runId)}`)
  ws.onmessage = (ev) => {
    try {
      onMessage(JSON.parse(ev.data))
    } catch {
      // ignore malformed messages
    }
  }
  ws.onclose = () => {
    if (onClose) onClose()
  }
  return ws
}
