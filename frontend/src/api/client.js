// Local default; Render build sets VITE_API_BASE_URL=/api (same-origin)
const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api').replace(/\/$/, '')

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  })

  if (!res.ok) {
    let detail = `HTTP ${res.status}`
    try {
      const body = await res.json()
      detail = body?.detail || detail
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(detail)
  }

  return res.json()
}

export async function listTickets({ verdict, status } = {}) {
  const params = new URLSearchParams()
  if (verdict && verdict !== 'ALL') params.set('verdict', verdict)
  if (status && status !== 'ALL') params.set('status', status)
  const qs = params.toString()
  return request(`/tickets${qs ? `?${qs}` : ''}`)
}

export async function createTicket(payload) {
  return request('/tickets', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function getTicketDetail(ticketId) {
  return request(`/tickets/${encodeURIComponent(ticketId)}`)
}

export async function retriageTicket(ticketId) {
  return request(`/tickets/${encodeURIComponent(ticketId)}/retriage`, {
    method: 'POST',
  })
}

export async function patchTicket(ticketId, updates) {
  return request(`/tickets/${encodeURIComponent(ticketId)}`, {
    method: 'PATCH',
    body: JSON.stringify(updates),
  })
}

export async function resetDemo() {
  return request('/tickets/reset', {
    method: 'DELETE',
  })
}

export async function getHealth() {
  return request('/health')
}

export async function getSiemStats() {
  return request('/siem/stats')
}

export async function seedSiem() {
  return request('/siem/seed', { method: 'POST' })
}

export async function ingestSiemLogs(payload) {
  return request('/siem/ingest', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function getSiemFindings(limit = 50) {
  return request(`/siem/findings?limit=${limit}`)
}

export async function runSiemScan(payload = {}) {
  return request('/siem/scan', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
}

export async function ingestOtxAlerts(limit = 20) {
  return request('/alerts/ingest-otx', {
    method: 'POST',
    body: JSON.stringify({ limit }),
  })
}

export async function listAlerts(limit = 50) {
  return request(`/alerts?limit=${limit}`)
}

export async function listIocs(limit = 100) {
  return request(`/alerts/iocs?limit=${limit}`)
}

export async function listTriageRuns(limit = 50) {
  return request(`/alerts/triage-runs?limit=${limit}`)
}
