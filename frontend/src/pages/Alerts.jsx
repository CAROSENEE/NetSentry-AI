import { useState } from 'react'
import { Search } from 'lucide-react'
import { AlertDrawer, AlertTable } from '../components/AlertTable'
import Card from '../components/Card'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { useAsync, useDebounced } from '../hooks/useAsync'
import { api } from '../services/api'
import { SEVERITIES, SOURCE_LABEL, STATUSES, canWrite } from '../services/format'

const CATEGORIES = ['Port Scanning', 'DDoS / DoS', 'Brute Force', 'Suspicious Connection', 'Abnormal Traffic Volume', 'Network Anomaly', 'Web Attack', 'Botnet', 'Other Attack']
const PAGE = 20

export default function Alerts() {
  const { user } = useAuth()
  const [f, setF] = useState({ severity: '', status: '', category: '', source_type: '', method: '', search: '', sort: 'severity' })
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState(null)
  const q = useDebounced(f.search)
  const { data, error, loading, reload } = useAsync(() => api.alerts({ ...f, search: q.trim(), skip: page * PAGE, limit: PAGE }),
    [f.severity, f.status, f.category, f.source_type, f.method, f.sort, q, page])
  const set = (k) => (e) => { setF({ ...f, [k]: e.target.value }); setPage(0) }
  const setStatus = async (a, status) => { setSelected(await api.setAlertStatus(a.id, status)); reload() }
  const total = data?.total ?? 0, pages = Math.max(1, Math.ceil(total / PAGE))
  const Sel = ({ k, label, opts }) => (
    <select aria-label={label} className="input" value={f[k]} onChange={set(k)}><option value="">{label}</option>{opts.map((o) => Array.isArray(o) ? <option key={o[0]} value={o[0]}>{o[1]}</option> : <option key={o}>{o}</option>)}</select>)

  return (
    <>
      <PageHeader title="Security alerts" subtitle="Every detection with its severity, reason and a status you can manage. Click a row for full evidence." />
      <Card>
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="relative sm:col-span-2 lg:col-span-4">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
            <input aria-label="Search alerts" className="input pl-9" placeholder="Search by IP, event ID or reason" value={f.search} onChange={set('search')} />
          </div>
          <Sel k="severity" label="All severities" opts={SEVERITIES} /><Sel k="status" label="All statuses" opts={STATUSES} />
          <Sel k="category" label="All categories" opts={CATEGORIES} /><Sel k="source_type" label="All sources" opts={Object.entries(SOURCE_LABEL)} />
          <Sel k="method" label="All methods" opts={[['rule', 'Rule-based'], ['ml', 'ML model']]} /><Sel k="sort" label="Sort" opts={[['severity', 'Most severe first'], ['newest', 'Newest first']]} />
        </div>
        <ErrorBox message={error} onRetry={reload} />
        {loading && !data && <Spinner />}
        {data && <AlertTable alerts={data.items} onSelect={setSelected} />}
        {total > PAGE && (
          <div className="mt-4 flex items-center justify-between text-sm text-muted"><span>{total} alerts</span>
            <div className="flex items-center gap-2"><button className="btn-ghost px-3 py-1.5" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page + 1} of {pages}</span>
              <button className="btn-ghost px-3 py-1.5" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next</button></div></div>)}
      </Card>
      <AlertDrawer alert={selected} onClose={() => setSelected(null)} onStatus={setStatus} canEdit={canWrite(user)} />
    </>
  )
}
