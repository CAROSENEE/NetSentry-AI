import { useState } from 'react'
import { Activity, Ban, Check, Download, Plus, RotateCcw, Shield, Trash2 } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import Card from '../components/Card'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { canWrite, formatDate, num } from '../services/format'

const EMPTY_PACKET = {
  source_ip: '192.0.2.25', destination_ip: '198.51.100.20', protocol: 'TCP', direction: 'OUTBOUND',
  source_port: 51514, destination_port: 443, size_bytes: 512,
}
const EMPTY_RULE = {
  name: '', action: 'ALLOW', priority: 60, direction: 'ANY', protocol: 'ANY', source: '*', destination: '*', ports: '*', description: '',
}

function Metric({ label, value, caption, icon: Icon, tone }) {
  const tones = {
    blue: 'text-cyan2 bg-cyan2/10 border-cyan2/20', green: 'text-neon bg-neon/10 border-neon/20',
    red: 'text-danger bg-danger/10 border-danger/20', amber: 'text-warn bg-warn/10 border-warn/20',
  }
  return (
    <div className="glass relative overflow-hidden p-4">
      <div className="flex items-center justify-between text-xs text-muted"><span>{label}</span><span className={`grid h-8 w-8 place-items-center rounded-lg border ${tones[tone]}`}><Icon className="h-4 w-4" /></span></div>
      <div className="mt-2 text-2xl font-bold text-white">{num(value)}</div>
      <div className="mt-1 text-xs text-muted">{caption}</div>
    </div>
  )
}

export default function FirewallLab() {
  const { user } = useAuth()
  const { data, loading, error, reload } = useAsync(() => api.firewallState(), [])
  const [packet, setPacket] = useState(EMPTY_PACKET)
  const [rule, setRule] = useState(EMPTY_RULE)
  const [decision, setDecision] = useState(null)
  const [busy, setBusy] = useState('')
  const [actionError, setActionError] = useState('')
  const writer = canWrite(user)

  const updatePacket = (event) => {
    const { name, value } = event.target
    setPacket((current) => ({ ...current, [name]: ['source_port', 'destination_port', 'size_bytes'].includes(name) ? Number(value) : value }))
  }
  const updateRule = (event) => {
    const { name, value } = event.target
    setRule((current) => ({ ...current, [name]: name === 'priority' ? Number(value) : value }))
  }

  const inspect = async (event) => {
    event.preventDefault(); setBusy('packet'); setActionError('')
    try {
      const result = await api.firewallInspect(packet)
      setDecision(result.result)
      await reload()
    } catch (err) { setActionError(err.message) }
    finally { setBusy('') }
  }

  const runDemo = async () => {
    setBusy('demo'); setActionError('')
    try {
      const result = await api.firewallDemo()
      setDecision(result.results.at(-1) || null)
      await reload()
    } catch (err) { setActionError(err.message) }
    finally { setBusy('') }
  }

  const addRule = async (event) => {
    event.preventDefault(); setBusy('rule'); setActionError('')
    try {
      await api.firewallAddRule(rule)
      setRule({ ...EMPTY_RULE, priority: ((data?.rules?.length || 5) + 1) * 10 })
      await reload()
    } catch (err) { setActionError(err.message) }
    finally { setBusy('') }
  }

  const removeRule = async (item) => {
    setBusy(`delete-${item.id}`); setActionError('')
    try { await api.firewallDeleteRule(item.id); await reload() }
    catch (err) { setActionError(err.message) }
    finally { setBusy('') }
  }

  const reset = async () => {
    if (!window.confirm('Clear your firewall lab session and restore the starter rules?')) return
    setBusy('reset'); setActionError('')
    try { await api.firewallReset(); setDecision(null); await reload() }
    catch (err) { setActionError(err.message) }
    finally { setBusy('') }
  }

  const exportState = async () => {
    try {
      const snapshot = await api.firewallState()
      const blob = new Blob([JSON.stringify({ exported_at: new Date().toISOString(), state: snapshot }, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url; link.download = `netsentry-firewall-${new Date().toISOString().slice(0, 10)}.json`
      document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url)
    } catch (err) { setActionError(err.message) }
  }

  return (
    <>
      <PageHeader title="Firewall policy lab" subtitle="Try ordered allow/deny rules, stateful TCP replies and explainable traffic signals with synthetic packets only.">
        <div className="flex flex-wrap gap-2">
          <button className="btn-ghost" onClick={exportState} disabled={!data}><Download className="h-4 w-4" /> Export JSON</button>
          <button className="btn-ghost" onClick={reset} disabled={!writer || !!busy}><RotateCcw className="h-4 w-4" /> Reset lab</button>
          <button className="btn-primary" onClick={runDemo} disabled={!writer || !!busy}><Activity className="h-4 w-4" /> {busy === 'demo' ? 'Running…' : 'Run demo traffic'}</button>
        </div>
      </PageHeader>
      <ErrorBox message={error || actionError} onRetry={error ? reload : undefined} />
      {loading && !data && <Spinner label="Loading firewall policy…" />}
      {data && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-warn/20 bg-warn/5 px-4 py-3 text-sm">
            <div className="flex items-center gap-2 text-warn"><Shield className="h-4 w-4" /><b>Simulation mode</b></div>
            <p className="text-xs text-slate-300">Synthetic records only. No live packets are captured or blocked; OS firewall settings are untouched.</p>
          </div>
          {!writer && <p className="text-sm text-warn">Your role is read-only. You can inspect saved lab state, while packet and rule actions need analyst or admin access.</p>}

          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            <Metric label="PACKETS INSPECTED" value={data.metrics.inspected} caption="current lab session" icon={Activity} tone="blue" />
            <Metric label="ALLOWED" value={data.metrics.allowed} caption="matched allow or TCP state" icon={Check} tone="green" />
            <Metric label="BLOCKED" value={data.metrics.blocked} caption="explicit or default deny" icon={Ban} tone="red" />
            <Metric label="BEHAVIOR ALERTS" value={data.metrics.alerts} caption={`${data.metrics.active_flows} active TCP flows`} icon={Shield} tone="amber" />
          </div>

          <div className="grid gap-5 xl:grid-cols-[1.2fr_.8fr]">
            <Card title="Traffic decisions · last 60 seconds">
              <div className="h-64">
                {data.metrics.inspected === 0 ? <div className="grid h-full place-items-center text-sm text-muted">Run the demo or inspect a packet to fill this chart.</div> : (
                  <ResponsiveContainer width="100%" height="100%"><BarChart data={data.chart} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                    <CartesianGrid stroke="rgba(255,255,255,0.07)" vertical={false} />
                    <XAxis dataKey="label" stroke="#8394A8" fontSize={10} tickLine={false} axisLine={false} />
                    <YAxis allowDecimals={false} stroke="#8394A8" fontSize={10} tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={{ background: '#0D1520', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 12, fontSize: 12 }} />
                    <Bar dataKey="allow" name="Allowed" stackId="traffic" fill="#59FFB4" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="deny" name="Blocked" stackId="traffic" fill="#FF8A4C" radius={[3, 3, 0, 0]} />
                  </BarChart></ResponsiveContainer>
                )}
              </div>
            </Card>
            <Card title="Latest decision trace">
              {decision ? (
                <div className="space-y-4">
                  <div className={`flex items-center justify-between rounded-xl border p-4 ${decision.action === 'ALLOW' ? 'border-neon/25 bg-neon/5' : 'border-danger/25 bg-danger/5'}`}>
                    <div><div className="text-xs text-muted">POLICY DECISION</div><div className={`mt-1 text-xl font-bold ${decision.action === 'ALLOW' ? 'text-neon' : 'text-danger'}`}>{decision.action}</div></div>
                    <div className="text-right"><div className="text-xs text-muted">SIGNAL SCORE</div><div className="mt-1 font-mono text-white">{decision.anomaly_score} / 100</div></div>
                  </div>
                  <div><div className="text-xs uppercase tracking-wide text-muted">Matched policy</div><div className="mt-1 font-semibold text-white">{decision.rule_name}</div><p className="mt-1 text-sm text-slate-300">{decision.reason}</p></div>
                  <div className="rounded-lg border border-white/10 bg-white/[0.03] p-3"><div className="text-xs uppercase tracking-wide text-muted">Behavior check · {decision.severity}</div>
                    <p className="mt-1 text-sm text-slate-300">{decision.anomaly_reasons.length ? decision.anomaly_reasons.join(' · ') : 'No unusual source behavior observed.'}</p></div>
                </div>
              ) : <div className="grid min-h-52 place-items-center text-center"><div><Shield className="mx-auto h-8 w-8 text-cyan2" /><p className="mt-3 font-semibold text-white">Ready to inspect</p><p className="mt-1 max-w-xs text-sm text-muted">Submit a synthetic packet to see the matching rule and explanation.</p></div></div>}
            </Card>
          </div>

          <div className="grid gap-5 xl:grid-cols-[1fr_1fr]">
            <Card title="Inspect a packet">
              <form onSubmit={inspect} className="grid gap-3 sm:grid-cols-2">
                {[['source_ip', 'Source IP'], ['destination_ip', 'Destination IP']].map(([name, label]) => (
                  <label key={name} className="label">{label}<input className="input mt-1" name={name} value={packet[name]} onChange={updatePacket} required /></label>))}
                <label className="label">Direction<select className="input mt-1" name="direction" value={packet.direction} onChange={updatePacket}><option>OUTBOUND</option><option>INBOUND</option></select></label>
                <label className="label">Protocol<select className="input mt-1" name="protocol" value={packet.protocol} onChange={updatePacket}><option>TCP</option><option>UDP</option><option>ICMP</option></select></label>
                <label className="label">Source port<input className="input mt-1" type="number" min="0" max="65535" name="source_port" value={packet.source_port} onChange={updatePacket} /></label>
                <label className="label">Destination port<input className="input mt-1" type="number" min="0" max="65535" name="destination_port" value={packet.destination_port} onChange={updatePacket} /></label>
                <label className="label sm:col-span-2">Packet size (bytes)<input className="input mt-1" type="number" min="1" max="65535" name="size_bytes" value={packet.size_bytes} onChange={updatePacket} /></label>
                <button className="btn-primary sm:col-span-2" disabled={!writer || !!busy}><Shield className="h-4 w-4" /> {busy === 'packet' ? 'Inspecting…' : 'Inspect packet'}</button>
              </form>
            </Card>
            <Card title={`Policy rules (${data.rules.length})`}>
              <p className="mb-3 text-xs text-muted">Ascending priority order. First match wins; unmatched traffic is denied.</p>
              <div className="max-h-[390px] space-y-2 overflow-y-auto pr-1">
                {data.rules.map((item) => (
                  <div key={item.id} className="flex items-start gap-3 rounded-xl border border-white/10 bg-white/[0.025] p-3">
                    <span className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-cyan2/20 bg-cyan2/5 font-mono text-xs text-cyan2">{item.priority}</span>
                    <div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><b className="text-sm text-white">{item.name}</b><span className={`rounded px-2 py-0.5 font-mono text-[10px] ${item.action === 'ALLOW' ? 'bg-neon/10 text-neon' : 'bg-danger/10 text-danger'}`}>{item.action}</span></div>
                      <div className="mt-1 break-all font-mono text-[10px] text-muted">{item.direction} · {item.protocol} · {item.source} → {item.destination} · port {item.ports}</div>
                      {item.description && <p className="mt-1 text-xs text-slate-400">{item.description}</p>}</div>
                    {item.system ? <span className="pt-1 text-[10px] text-muted">STARTER</span> : <button className="rounded-lg p-1.5 text-muted hover:bg-danger/10 hover:text-danger disabled:opacity-40" onClick={() => removeRule(item)} disabled={!writer || !!busy} title={`Remove ${item.name}`} aria-label={`Remove ${item.name}`}><Trash2 className="h-4 w-4" /></button>}
                  </div>))}
              </div>
            </Card>
          </div>

          <Card title="Add a policy rule">
            <form onSubmit={addRule} className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <label className="label xl:col-span-2">Rule name<input className="input mt-1" name="name" maxLength="64" value={rule.name} onChange={updateRule} placeholder="e.g. Allow lab web server" required /></label>
              <label className="label">Action<select className="input mt-1" name="action" value={rule.action} onChange={updateRule}><option>ALLOW</option><option>DENY</option></select></label>
              <label className="label">Priority<input className="input mt-1" type="number" min="1" max="9999" name="priority" value={rule.priority} onChange={updateRule} required /></label>
              <label className="label">Direction<select className="input mt-1" name="direction" value={rule.direction} onChange={updateRule}><option>ANY</option><option>INBOUND</option><option>OUTBOUND</option></select></label>
              <label className="label">Protocol<select className="input mt-1" name="protocol" value={rule.protocol} onChange={updateRule}><option>ANY</option><option>TCP</option><option>UDP</option><option>ICMP</option></select></label>
              <label className="label">Destination ports<input className="input mt-1" name="ports" value={rule.ports} onChange={updateRule} placeholder="* / 443 / 80,443 / 8000-8100" /></label>
              <label className="label">Source IP / CIDR<input className="input mt-1" name="source" value={rule.source} onChange={updateRule} placeholder="* or 192.0.2.0/24" /></label>
              <label className="label">Destination IP / CIDR<input className="input mt-1" name="destination" value={rule.destination} onChange={updateRule} placeholder="* or 198.51.100.10/32" /></label>
              <label className="label xl:col-span-2">Description<input className="input mt-1" name="description" maxLength="180" value={rule.description} onChange={updateRule} placeholder="Why should this traffic be allowed or denied?" /></label>
              <button className="btn-primary xl:col-span-4" disabled={!writer || !!busy}><Plus className="h-4 w-4" /> {busy === 'rule' ? 'Adding…' : 'Add rule'}</button>
            </form>
          </Card>

          <Card title={`Recent traffic (${num(data.metrics.inspected)} total)`}>
            {data.logs.length === 0 ? <p className="py-8 text-center text-sm text-muted">No firewall events yet. Run the demo traffic above.</p> : (
              <div className="overflow-x-auto"><table className="w-full min-w-[760px]">
                <thead><tr className="border-b border-white/10">{['Decision', 'Source', 'Destination', 'Protocol / port', 'Policy', 'Time', 'Signal'].map((head) => <th className="th" key={head}>{head}</th>)}</tr></thead>
                <tbody className="divide-y divide-white/5">{data.logs.slice(0, 15).map((event) => (
                  <tr key={event.id} className="hover:bg-white/[0.025]">
                    <td className={`td font-mono text-xs font-semibold ${event.action === 'ALLOW' ? 'text-neon' : 'text-danger'}`}>{event.action}</td>
                    <td className="td font-mono text-xs text-slate-300">{event.packet.source_ip}</td>
                    <td className="td font-mono text-xs text-slate-300">{event.packet.destination_ip}</td>
                    <td className="td font-mono text-xs">{event.packet.protocol} / {event.packet.destination_port || '—'}</td>
                    <td className="td text-xs">{event.rule_name}</td><td className="td whitespace-nowrap text-xs text-muted">{formatDate(event.timestamp)}</td>
                    <td className={`td text-xs ${event.severity === 'high' ? 'text-danger' : event.severity === 'watch' ? 'text-warn' : 'text-muted'}`}>{event.severity === 'normal' ? '—' : `${event.severity} · ${event.anomaly_score}`}</td>
                  </tr>))}</tbody>
              </table></div>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
