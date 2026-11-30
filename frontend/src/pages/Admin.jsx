import { useState } from 'react'
import { Activity, Bell, Database, Users } from 'lucide-react'
import { AlertDrawer, AlertTable } from '../components/AlertTable'
import { SourceBadge } from '../components/Badges'
import Card from '../components/Card'
import { CategoryBars, DailyBars } from '../components/Charts'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { bytes, formatDate, num } from '../services/format'

const Stat = ({ icon: Icon, label, value, tone }) => (
  <div className="glass flex items-center gap-4 p-5"><span className={`grid h-11 w-11 place-items-center rounded-xl bg-white/5 ${tone}`}><Icon className="h-5 w-5" /></span>
    <div><div className="font-mono text-2xl text-white">{value}</div><div className="text-sm text-muted">{label}</div></div></div>
)

export default function Admin() {
  const { user: me } = useAuth()
  const stats = useAsync(() => api.adminStats(), [])
  const users = useAsync(() => api.adminUsers(), [])
  const analyses = useAsync(() => api.adminAnalyses(), [])
  const alerts = useAsync(() => api.adminAlerts({ limit: 40 }), [])
  const [level, setLevel] = useState('')
  const logs = useAsync(() => api.adminLogs({ level, limit: 60 }), [level])
  const [err, setErr] = useState('')
  const [selected, setSelected] = useState(null)
  const s = stats.data

  const act = async (fn) => { setErr(''); try { await fn(); users.reload(); logs.reload(); stats.reload() } catch (e) { setErr(e.message) } }
  const setStatus = async (a, status) => { setSelected({ ...(await api.setAlertStatus(a.id, status)), username: a.username }); alerts.reload() }

  return (
    <>
      <PageHeader title="Admin panel" subtitle="Platform-wide users, analysis activity, alerts and audit logs. Authorisation is enforced by the backend." />
      <ErrorBox message={err || stats.error || users.error} />
      {stats.loading && <Spinner />}
      {s && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Stat icon={Users} label={`Users (${s.active_users} active)`} value={s.total_users} tone="text-cyan2" />
            <Stat icon={Activity} label="Analyses" value={s.analyses} tone="text-neon" /><Stat icon={Bell} label="Alerts" value={s.total_alerts} tone="text-sev-high" />
            <Stat icon={Database} label="Packets analysed" value={num(s.total_packets)} tone="text-white" />
          </div>
          <p className="text-xs text-muted">Analyses by source: {Object.entries(s.analyses_by_source).map(([k, v]) => `${k} ${v}`).join(' · ') || 'none'} · Roles: {Object.entries(s.users_by_role).map(([k, v]) => `${k} ${v}`).join(' · ')}</p>
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="Platform activity, last 14 days"><DailyBars daily={s.daily} keys={[['alerts', 'Alerts', '#FF8A4C'], ['analyses', 'Analyses', '#4DD8E8']]} /></Card>
            <Card title="Alert categories (all users)"><CategoryBars byCategory={s.by_category} /></Card>
          </div>

          <Card title="Users">
            {users.loading ? <Spinner /> : (
              <div className="overflow-x-auto"><table className="w-full min-w-[620px]">
                <thead><tr className="border-b border-white/10">{['User', 'Role', 'Analyses', 'Joined', 'Status'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-white/5">{(users.data || []).map((u) => (
                  <tr key={u.id}><td className="td"><div className="font-semibold text-white">{u.username}</div><div className="text-xs text-muted">{u.email}</div></td>
                    <td className="td"><select aria-label={`Role for ${u.username}`} className="input w-32 py-1.5" value={u.role} disabled={u.id === me.id} onChange={(e) => act(() => api.setRole(u.id, e.target.value))}>
                      <option>admin</option><option>analyst</option><option>viewer</option></select></td>
                    <td className="td font-mono text-xs">{u.analysis_count}</td><td className="td whitespace-nowrap text-xs text-muted">{formatDate(u.created_at)}</td>
                    <td className="td"><button disabled={u.id === me.id} aria-pressed={u.is_active} onClick={() => act(() => api.setActive(u.id, !u.is_active))}
                      className={`rounded-full border px-3 py-1 text-xs font-semibold disabled:opacity-40 ${u.is_active ? 'border-neon/30 bg-neon/10 text-neon' : 'border-danger/30 bg-danger/10 text-danger'}`}>{u.is_active ? 'Active' : 'Disabled'}</button></td></tr>))}</tbody></table></div>)}
          </Card>

          <Card title="Analysis activity">
            {analyses.loading ? <Spinner /> : (
              <div className="overflow-x-auto"><table className="w-full min-w-[720px]">
                <thead><tr className="border-b border-white/10">{['Analysis', 'User', 'Source', 'Packets', 'Alerts', 'Date'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-white/5">{(analyses.data || []).map((a) => (
                  <tr key={a.id}><td className="td font-semibold text-white">{a.title}</td><td className="td text-xs">{a.username}</td><td className="td"><SourceBadge value={a.source_type} /></td>
                    <td className="td font-mono text-xs">{num(a.total_packets)} <span className="text-muted">({bytes(a.total_bytes)})</span></td><td className="td font-mono text-xs">{a.alert_count}</td><td className="td text-xs text-muted">{formatDate(a.created_at)}</td></tr>))}</tbody></table></div>)}
          </Card>

          <Card title="Security alerts (all users, most severe first)">
            {alerts.loading ? <Spinner /> : <AlertTable alerts={alerts.data || []} onSelect={setSelected} compact />}
          </Card>

          <Card title="System logs" action={<select aria-label="Log level" className="input w-36 py-1.5" value={level} onChange={(e) => setLevel(e.target.value)}><option value="">All levels</option><option value="info">Info</option><option value="warning">Warnings</option></select>}>
            {logs.loading ? <Spinner /> : (
              <ul className="max-h-96 space-y-2 overflow-y-auto pr-1 font-mono text-xs">
                {(logs.data || []).map((l) => (
                  <li key={l.id} className="flex flex-wrap gap-x-3"><span className="text-muted">{formatDate(l.created_at)}</span><span className={l.level === 'warning' ? 'text-warn' : 'text-neon'}>{l.level}</span>
                    <span className="text-white">{l.username || 'system'}</span><span className="text-slate-400">{l.action}</span><span className="text-slate-500">{l.detail}</span></li>))}
              </ul>)}
            <p className="mt-3 text-xs text-muted">Logs record actions only. Passwords, tokens and packet contents are never written to them.</p>
          </Card>
        </div>
      )}
      <AlertDrawer alert={selected} onClose={() => setSelected(null)} onStatus={setStatus} canEdit />
    </>
  )
}
