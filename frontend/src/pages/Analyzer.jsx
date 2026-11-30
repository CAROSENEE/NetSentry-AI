import { useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Loader2, UploadCloud } from 'lucide-react'
import AnalysisView from '../components/AnalysisView'
import { SourceBadge } from '../components/Badges'
import Card from '../components/Card'
import EngineBanner from '../components/EngineBanner'
import PageHeader from '../components/PageHeader'
import { Empty, ErrorBox, Spinner } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'
import { ALLOWED_EXT, bytes, canWrite, captureFileProblem, formatDate, num } from '../services/format'

const MAX_MB = 25

export default function Analyzer() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { user } = useAuth()
  const input = useRef(null)
  const [drag, setDrag] = useState(false)
  const [file, setFile] = useState(null)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const history = useAsync(() => api.analyses({ limit: 20 }), [id])
  const current = useAsync(() => (id ? api.analysis(id) : Promise.resolve(null)), [id])
  const writer = canWrite(user)

  const choose = (f) => { setError(''); setProblem(captureFileProblem(f, MAX_MB)); setFile(f || null) }
  const onDrop = (e) => { e.preventDefault(); setDrag(false); if (writer) choose(e.dataTransfer.files?.[0]) }
  const analyse = async () => {
    const p = captureFileProblem(file, MAX_MB)
    setProblem(p); setError('')
    if (p) return
    setBusy(true)
    try { const a = await api.uploadPcap(file); setFile(null); navigate(`/analyzer/${a.id}`) } catch (e) { setError(e.message) } finally { setBusy(false) }
  }

  return (
    <>
      <PageHeader title="PCAP analyzer" subtitle="Upload a capture of traffic you are authorised to inspect. Files are validated, read as data only, analysed, then deleted; only summaries are stored." />
      <div className="space-y-5">
        <EngineBanner />
        <Card>
          <div role="button" tabIndex={writer ? 0 : -1} aria-disabled={!writer} aria-label="Drop a capture file here or press Enter to browse"
            onClick={() => writer && input.current?.click()} onKeyDown={(e) => writer && (e.key === 'Enter' || e.key === ' ') && input.current?.click()}
            onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
            className={`grid cursor-pointer place-items-center rounded-2xl border-2 border-dashed px-6 py-12 text-center transition-colors ${drag ? 'border-neon bg-neon/10' : 'border-white/15 hover:border-neon/50'} ${!writer ? 'cursor-not-allowed opacity-60' : ''}`}>
            <UploadCloud className="mb-3 h-9 w-9 text-neon" />
            <p className="font-semibold text-white">{file ? file.name : 'Drag and drop a capture here, or click to browse'}</p>
            <p className="mt-1 text-sm text-muted">{file ? bytes(file.size) : `${ALLOWED_EXT.join(', ')} · up to ${MAX_MB} MB (server limit may be lower)`}</p>
            <input ref={input} type="file" accept={ALLOWED_EXT.join(',')} className="sr-only" aria-label="Capture file" onChange={(e) => choose(e.target.files?.[0])} />
          </div>
          {!writer && <p className="mt-3 text-sm text-warn">Your role is read-only, so uploads are disabled.</p>}
          {problem && <p className="mt-3 text-sm text-danger" role="alert">{problem}</p>}
          <div className="mt-4"><ErrorBox message={error} /></div>
          <div className="mt-4 flex items-center gap-3">
            <button className="btn-primary" onClick={analyse} disabled={!file || busy || !writer}>{busy ? <><Loader2 className="h-4 w-4 animate-spin" />Analysing…</> : 'Analyse capture'}</button>
            {file && !busy && <button className="btn-ghost" onClick={() => { setFile(null); setProblem('') }}>Clear</button>}
          </div>
        </Card>

        {id && current.loading && <Spinner label="Loading analysis…" />}
        {id && <ErrorBox message={current.error} onRetry={current.reload} />}
        {id && current.data && <AnalysisView analysis={current.data} onDeleted={() => { history.reload(); navigate('/analyzer') }} />}

        <Card title="Previous analyses">
          {history.loading && !history.data && <Spinner />}
          {history.data && history.data.length === 0 && <Empty title="Nothing analysed yet">Upload a capture above to get started.</Empty>}
          {history.data && history.data.length > 0 && (
            <div className="overflow-x-auto"><table className="w-full min-w-[640px]">
              <thead><tr className="border-b border-white/10">{['Name', 'Source', 'Packets', 'Alerts', 'Analysed'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody className="divide-y divide-white/5">{history.data.map((a) => (
                <tr key={a.id} className={`hover:bg-white/[0.04] ${String(a.id) === id ? 'bg-neon/5' : ''}`}>
                  <td className="td"><Link className="font-semibold text-white hover:text-neon" to={`/analyzer/${a.id}`}>{a.title}</Link></td>
                  <td className="td"><SourceBadge value={a.source_type} /></td><td className="td font-mono text-xs">{num(a.total_packets)}</td>
                  <td className="td font-mono text-xs">{a.alert_count}</td><td className="td text-xs text-muted">{formatDate(a.created_at)}</td></tr>))}</tbody></table></div>
          )}
        </Card>
      </div>
    </>
  )
}
