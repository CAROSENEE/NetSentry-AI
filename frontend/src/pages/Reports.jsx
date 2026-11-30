import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Download } from 'lucide-react'
import { SourceBadge } from '../components/Badges'
import Card from '../components/Card'
import PageHeader from '../components/PageHeader'
import { Empty, ErrorBox, Spinner } from '../components/States'
import { useAsync } from '../hooks/useAsync'
import { api, downloadAnalysisReport, downloadSummaryReport } from '../services/api'
import { formatDate, num } from '../services/format'

export default function Reports() {
  const { data, error, loading, reload } = useAsync(() => api.analyses({ limit: 100 }), [])
  const [busy, setBusy] = useState('')
  const [err, setErr] = useState('')
  const run = async (key, fn) => { setBusy(key); setErr(''); try { await fn() } catch (e) { setErr(e.message) } finally { setBusy('') } }
  return (
    <>
      <PageHeader title="Reports" subtitle="Download PDF reports. Each states its data source and whether detection was rule-based or ML.">
        <button className="btn-primary" disabled={busy === 'all'} onClick={() => run('all', downloadSummaryReport)}><Download className="h-4 w-4" />{busy === 'all' ? 'Preparing…' : 'Summary report (all analyses)'}</button>
      </PageHeader>
      <ErrorBox message={error || err} onRetry={error ? reload : undefined} />
      <Card title="Per-analysis reports">
        {loading && <Spinner />}
        {data && data.length === 0 && <Empty title="No analyses yet">Analyse a capture in the <Link className="text-cyan2" to="/analyzer">PCAP Analyzer</Link> to create reports.</Empty>}
        {data && data.length > 0 && (
          <div className="overflow-x-auto"><table className="w-full min-w-[680px]">
            <thead><tr className="border-b border-white/10">{['Analysis', 'Source', 'Packets', 'Alerts', 'Date', ''].map((h, i) => <th key={i} className="th">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-white/5">{data.map((a) => (
              <tr key={a.id}><td className="td font-semibold text-white">{a.title}</td><td className="td"><SourceBadge value={a.source_type} /></td><td className="td font-mono text-xs">{num(a.total_packets)}</td>
                <td className="td font-mono text-xs">{a.alert_count}</td><td className="td text-xs text-muted">{formatDate(a.created_at)}</td>
                <td className="td text-right"><button className="btn-ghost px-3 py-1.5" disabled={busy === a.id} onClick={() => run(a.id, () => downloadAnalysisReport(a.id))} aria-label={`Download report for ${a.title}`}><Download className="h-4 w-4" />PDF</button></td></tr>))}</tbody></table></div>)}
      </Card>
    </>
  )
}
