import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Activity, Bell, ShieldAlert, ShieldCheck, ShieldQuestion, Swords } from 'lucide-react'
import { AlertDrawer, AlertTable } from '../components/AlertTable'
import { SourceBadge } from '../components/Badges'
import Card from '../components/Card'
import { CategoryBars, ProtocolDistribution, SeverityBars, TrafficTimeline } from '../components/Charts'
import EngineBanner from '../components/EngineBanner'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { SOURCE_LABEL, canWrite, num } from '../services/format'

function Stat({ icon: Icon, label, value, tone, hint }) {
  return (
    <div className="glass flex items-center gap-4 p-5" title={hint}>
      <span className={`grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-white/5 ${tone}`}><Icon className="h-5 w-5" /></span>
      <div className="min-w-0"><div className="font-mono text-2xl text-white">{num(value)}</div><div className="truncate text-sm text-muted">{label}</div></div>
    </div>
  )
}

export default function Dashboard() {
  const { user } = useAuth()
  const [source, setSource] = useState('')
  const [selected, setSelected] = useState(null)
  const { data, error, loading, reload } = useAsync(() => api.summary(source), [source])
  const setStatus = async (a, status) => { setSelected(await api.setAlertStatus(a.id, status)); reload() }

  return (
    <>
      <PageHeader title="Security dashboard" subtitle="Totals across the analyses you have run. Use the filter to separate real captures from simulated traffic.">
        <label className="flex items-center gap-2 text-sm text-muted">Data source
          <select className="input w-44" value={source} onChange={(e) => setSource(e.target.value)} aria-label="Filter by data source">
            <option value="">All sources</option>{Object.entries(SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </label>
      </PageHeader>
      <div className="space-y-5">
        <EngineBanner />
        <ErrorBox message={error} onRetry={reload} />
        {loading && !data && <Spinner />}
        {data && data.analyses === 0 && (
          <Card><p className="font-semibold text-white">No analyses yet{source ? ` for ${SOURCE_LABEL[source]}` : ''}</p>
            <p className="mt-1 text-sm text-muted">Upload a capture in the <Link className="text-cyan2" to="/analyzer">PCAP Analyzer</Link>{canWrite(user) && <>, or try a labelled simulation in the <Link className="text-cyan2" to="/monitor">Network Monitor</Link></>}.</p></Card>
        )}
        {data && data.analyses > 0 && (
          <>
            <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
              <Stat icon={Activity} label="Total packets analysed" value={data.total_packets} tone="text-cyan2" />
              <Stat icon={ShieldCheck} label="Normal traffic" value={data.normal_packets} tone="text-neon" hint="Packets not part of any flagged flow. Not a guarantee of safety." />
              <Stat icon={ShieldQuestion} label="Suspicious traffic" value={data.suspicious_packets} tone="text-warn" hint="Packets in flows flagged by suspicious-category detections." />
              <Stat icon={Swords} label="Detected attacks" value={data.detected_attacks} tone="text-sev-critical" hint="Alerts in attack categories (scan, flood, brute force, ...)." />
              <Stat icon={Bell} label="Security alerts" value={data.total_alerts} tone="text-sev-high" />
            </div>
            <div className="grid gap-5 lg:grid-cols-3">
              <Card title="Protocol distribution"><ProtocolDistribution protocols={data.protocols} /></Card>
              <Card title={data.latest ? `Traffic analysis: ${data.latest.title}` : 'Traffic analysis'} className="lg:col-span-2"
                action={data.latest && <div className="flex items-center gap-2"><SourceBadge value={data.latest.source_type} /><Link className="text-sm text-cyan2" to={`/analyzer/${data.latest.id}`}>Open</Link></div>}>
                <TrafficTimeline timeline={data.latest?.timeline} bucketSeconds={data.latest?.bucket_seconds} />
              </Card>
            </div>
            <div className="grid gap-5 lg:grid-cols-2">
              <Card title="Attack distribution"><CategoryBars byCategory={data.by_category} /></Card>
              <Card title="Alerts by severity"><SeverityBars bySeverity={data.by_severity} /></Card>
            </div>
            <Card title="Recent security events" action={<Link className="text-sm text-cyan2" to="/alerts">View all</Link>}>
              <AlertTable alerts={data.recent_alerts} onSelect={setSelected} compact />
            </Card>
          </>
        )}
      </div>
      <AlertDrawer alert={selected} onClose={() => setSelected(null)} onStatus={setStatus} canEdit={canWrite(user)} />
    </>
  )
}
