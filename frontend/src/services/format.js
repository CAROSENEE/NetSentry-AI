export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low']
export const STATUSES = ['New', 'Investigating', 'Resolved', 'False Positive']
export const SEV_HEX = { Critical: '#FF4D6D', High: '#FF8A4C', Medium: '#FFC247', Low: '#4DD8E8' }
export const SEV_CLASS = {
  Critical: 'text-sev-critical bg-sev-critical/10 border-sev-critical/40',
  High: 'text-sev-high bg-sev-high/10 border-sev-high/40',
  Medium: 'text-sev-medium bg-sev-medium/10 border-sev-medium/40',
  Low: 'text-sev-low bg-sev-low/10 border-sev-low/40',
}
export const SOURCE_LABEL = { pcap: 'Uploaded PCAP', live: 'Live capture', simulated: 'Simulated' }
export const CHART_COLORS = ['#59FFB4', '#4DD8E8', '#FFC247', '#FF8A4C', '#FF4D6D', '#A78BFA', '#7B8CA3', '#34D399']

export const formatDate = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '')
export const formatEpoch = (t) => new Date(t * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
export const formatClock = (t) => new Date(t * 1000).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
export const formatDay = (d) => new Date(d + 'T00:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
export const num = (n) => Number(n ?? 0).toLocaleString()
export const truncate = (s, n = 60) => (s.length > n ? s.slice(0, n - 1) + '…' : s)
export function bytes(n) {
  if (n < 1024) return `${n} B`
  const u = ['KB', 'MB', 'GB', 'TB']
  let i = -1
  do { n /= 1024; i++ } while (n >= 1024 && i < u.length - 1)
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${u[i]}`
}
export function duration(s) {
  if (s < 1) return `${(s * 1000).toFixed(0)} ms`
  if (s < 120) return `${s.toFixed(1)} s`
  if (s < 7200) return `${(s / 60).toFixed(1)} min`
  return `${(s / 3600).toFixed(1)} h`
}
export const validEmail = (s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)
export function passwordProblem(p) {
  if (p.length < 8) return 'Use at least 8 characters.'
  if (!/[A-Za-z]/.test(p) || !/\d/.test(p)) return 'Include at least one letter and one number.'
  return ''
}
export const ALLOWED_EXT = ['.pcap', '.pcapng', '.cap']
export function captureFileProblem(file, maxMb = 25) {
  if (!file) return 'Choose a capture file.'
  if (!ALLOWED_EXT.some((e) => file.name.toLowerCase().endsWith(e))) return 'Only .pcap, .pcapng and .cap files can be analysed.'
  if (file.size === 0) return 'The file is empty.'
  if (file.size > maxMb * 1024 * 1024) return `The file is larger than ${maxMb} MB.`
  return ''
}
export const canWrite = (user) => user && (user.role === 'admin' || user.role === 'analyst')
