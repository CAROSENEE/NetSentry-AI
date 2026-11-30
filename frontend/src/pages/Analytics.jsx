import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import Card from '../components/Card'
import { CategoryBars, DailyBars, ProtocolDistribution, SeverityBars } from '../components/Charts'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { bytes, num } from '../services/format'

export default function Analytics() {
  const sum = useAsync(() => api.summary(), [])
  const hist = useAsync(() => api.analyses({ limit: 30 }), [])
  const s = sum.data
  const rows = (hist.data || []).slice().reverse().map((a) => ({ name: `#${a.id}`, Packets: a.total_packets, Alerts: a.alert_count }))
  return (
    <>
      <PageHeader title="Analytics" subtitle="Traffic statistics, attack frequency and history across your analyses (real, live and simulated combined; filter on the dashboard)." />
      <ErrorBox message={sum.error} onRetry={sum.reload} />
      {sum.loading && <Spinner />}
      {s && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            {[['Analyses', s.analyses], ['Packets', num(s.total_packets)], ['Data volume', bytes(s.total_bytes)], ['Alerts', s.total_alerts]].map(([k, v]) => (
              <div key={k} className="glass px-4 py-3"><div className="font-mono text-xl text-white">{v}</div><div className="text-xs text-muted">{k}</div></div>))}
          </div>
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="Attack frequency, last 14 days"><DailyBars daily={s.daily} keys={[['alerts', 'Alerts raised', '#FF8A4C'], ['analyses', 'Analyses run', '#4DD8E8']]} /></Card>
            <Card title="Severity distribution"><SeverityBars bySeverity={s.by_severity} /></Card>
            <Card title="Attack category distribution"><CategoryBars byCategory={s.by_category} /></Card>
            <Card title="Protocol distribution"><ProtocolDistribution protocols={s.protocols} /></Card>
          </div>
          <Card title="Historical analysis (latest 30)">
            {rows.length === 0 ? <p className="py-8 text-center text-sm text-muted">No analyses yet.</p> : (
              <ResponsiveContainer width="100%" height={260}><BarChart data={rows} margin={{ left: -10, right: 8 }}>
                <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} /><XAxis dataKey="name" stroke="#8394A8" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis yAxisId="l" stroke="#8394A8" fontSize={11} tickLine={false} axisLine={false} tickFormatter={num} /><YAxis yAxisId="r" orientation="right" stroke="#8394A8" fontSize={11} tickLine={false} axisLine={false} allowDecimals={false} />
                <Tooltip contentStyle={{ background: '#0D1520', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 12, fontSize: 12 }} /><Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar yAxisId="l" dataKey="Packets" fill="#4DD8E8" radius={[4, 4, 0, 0]} /><Bar yAxisId="r" dataKey="Alerts" fill="#FF8A4C" radius={[4, 4, 0, 0]} /></BarChart></ResponsiveContainer>)}
          </Card>
          <Card title="Detection method"><p className="text-sm text-slate-300">Rule-based alerts: <span className="font-mono text-white">{s.by_method.rule || 0}</span> · ML alerts: <span className="font-mono text-white">{s.by_method.ml || 0}</span></p></Card>
        </div>
      )}
    </>
  )
}
