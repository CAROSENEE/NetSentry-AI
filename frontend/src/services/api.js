const BASE = import.meta.env.VITE_API_URL || ''
const KEY = 'ns_token'

let unauthorizedHandler = () => {}
export const onUnauthorized = (fn) => { unauthorizedHandler = fn }
export const getToken = () => { try { return localStorage.getItem(KEY) } catch { return null } }
export const setToken = (t) => { try { t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY) } catch { /* storage unavailable */ } }

export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status }
}

const qs = (params = {}) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null)).toString()
  return q ? `?${q}` : ''
}

async function request(path, { method = 'GET', body, form, raw = false, auth = true } = {}) {
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const token = getToken()
  if (auth && token) headers.Authorization = `Bearer ${token}`
  let res
  try {
    res = await fetch(`${BASE}/api${path}`, { method, headers, body: form ?? (body !== undefined ? JSON.stringify(body) : undefined) })
  } catch {
    throw new ApiError('Cannot reach the server. Check that the backend is running.', 0)
  }
  if (res.status === 401 && auth && token) unauthorizedHandler()
  if (!res.ok) {
    let msg = `Request failed (${res.status})`
    try { const d = await res.json(); if (d.detail) msg = typeof d.detail === 'string' ? d.detail : JSON.stringify(d.detail) } catch { /* non-JSON */ }
    throw new ApiError(msg, res.status)
  }
  if (res.status === 204) return null
  return raw ? res.blob() : res.json()
}

export const api = {
  register: (b) => request('/auth/register', { method: 'POST', body: b, auth: false }),
  login: (b) => request('/auth/login', { method: 'POST', body: b, auth: false }),
  logout: () => request('/auth/logout', { method: 'POST' }),
  me: () => request('/auth/me'),
  summary: (source_type) => request(`/dashboard/summary${qs({ source_type })}`),
  detection: () => request('/detection/overview'),
  monitorStatus: () => request('/monitor/status'),
  liveCapture: (b) => request('/monitor/capture', { method: 'POST', body: b }),
  firewallState: () => request('/firewall/state'),
  firewallInspect: (packet) => request('/firewall/packets', { method: 'POST', body: packet }),
  firewallDemo: () => request('/firewall/demo', { method: 'POST', body: {} }),
  firewallAddRule: (rule) => request('/firewall/rules', { method: 'POST', body: rule }),
  firewallDeleteRule: (id) => request(`/firewall/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  firewallReset: () => request('/firewall/reset', { method: 'POST', body: {} }),
  simulate: (scenario) => request('/analyses/simulate', { method: 'POST', body: { scenario } }),
  uploadPcap: (file) => { const f = new FormData(); f.append('file', file); return request('/analyses/pcap', { method: 'POST', form: f }) },
  analyses: (p) => request(`/analyses${qs(p)}`),
  analysis: (id) => request(`/analyses/${id}`),
  deleteAnalysis: (id) => request(`/analyses/${id}`, { method: 'DELETE' }),
  alerts: (p) => request(`/alerts${qs(p)}`),
  setAlertStatus: (id, status) => request(`/alerts/${id}`, { method: 'PATCH', body: { status } }),
  adminStats: () => request('/admin/stats'),
  adminUsers: () => request('/admin/users'),
  adminAnalyses: () => request('/admin/analyses'),
  adminAlerts: (p) => request(`/admin/alerts${qs(p)}`),
  adminLogs: (p) => request(`/admin/logs${qs(p)}`),
  setRole: (id, role) => request(`/admin/users/${id}/role`, { method: 'PATCH', body: { role } }),
  setActive: (id, active) => request(`/admin/users/${id}/active?active=${active}`, { method: 'PATCH' }),
}

async function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = name
  document.body.appendChild(a); a.click(); a.remove()
  URL.revokeObjectURL(url)
}
export const downloadAnalysisReport = async (id) => saveBlob(await request(`/analyses/${id}/report`, { raw: true }), `netsentry-report-${id}.pdf`)
export const downloadSummaryReport = async () => saveBlob(await request('/reports/summary', { raw: true }), 'netsentry-summary.pdf')
