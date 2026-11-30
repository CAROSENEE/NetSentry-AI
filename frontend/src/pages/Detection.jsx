import { Cpu, Ruler } from 'lucide-react'
import Card from '../components/Card'
import PageHeader from '../components/PageHeader'
import { ErrorBox, Spinner } from '../components/States'
import { useAsync } from '../hooks/useAsync'
import { api } from '../services/api'

const pct = (v) => (v == null ? 'n/a' : `${(v * 100).toFixed(1)}%`)

export default function Detection() {
  const { data, error, loading, reload } = useAsync(() => api.detection(), [])
  const e = data?.engine
  return (
    <>
      <PageHeader title="Intrusion detection" subtitle="How traffic is judged: transparent rules first, an optional ML classifier second. Alerts always say which one produced them." />
      <ErrorBox message={error} onRetry={reload} />
      {loading && <Spinner />}
      {data && (
        <div className="space-y-5">
          <Card title="Detection engine">
            <div className="flex items-start gap-3">
              {e.ml_available ? <Cpu className="mt-1 h-5 w-5 text-violet-300" /> : <Ruler className="mt-1 h-5 w-5 text-warn" />}
              <div className="text-sm">
                <p className="font-semibold text-white">{e.ml_available ? 'Rules + ML flow classifier' : 'Rule-based only'}</p>
                <p className="mt-1 text-slate-300">{e.message}</p>
              </div>
            </div>
            {e.ml_available ? (
              <div className="mt-5 space-y-4">
                <dl className="grid grid-cols-2 gap-3 md:grid-cols-4">
                  {[['Selected model', e.model_name], ['Dataset', e.dataset], ['Training rows', e.n_samples.toLocaleString()], ['Classes', e.classes.join(', ')]].map(([k, v]) => (
                    <div key={k} className="rounded-lg bg-white/[0.04] px-3 py-2"><dt className="text-xs text-muted">{k}</dt><dd className="break-words text-sm text-white">{v}</dd></div>))}
                </dl>
                <div className="overflow-x-auto"><table className="w-full min-w-[560px]">
                  <thead><tr className="border-b border-white/10">{['Model', 'Accuracy', 'Macro precision', 'Macro recall', 'Macro F1', 'Weighted F1'].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                  <tbody className="divide-y divide-white/5">{e.comparison.map((r) => (
                    <tr key={r.model} className={r.model === e.model_name ? 'bg-neon/5' : ''}><td className="td font-semibold text-white">{r.model}{r.model === e.model_name && <span className="ml-2 text-xs text-neon">selected</span>}</td>
                      {['accuracy', 'macro_precision', 'macro_recall', 'macro_f1', 'weighted_f1'].map((k) => <td key={k} className="td font-mono text-xs">{pct(r[k])}</td>)}</tr>))}</tbody></table></div>
                <ul className="list-disc space-y-1 pl-5 text-xs text-muted">{e.notes.map((n) => <li key={n}>{n}</li>)}</ul>
              </div>
            ) : (
              <div className="mt-5 rounded-xl border border-white/10 bg-white/[0.03] p-4 text-sm text-slate-300">
                <p className="font-semibold text-white">Enable ML</p>
                <ol className="mt-2 list-decimal space-y-1 pl-5">
                  <li>Download CIC-IDS2017 (or UNSW-NB15) flow CSVs from their publishers and put them in <code className="font-mono text-neon">datasets/</code>.</li>
                  <li>Run <code className="font-mono text-neon">python -m app.ml.train --dataset ../datasets</code> inside <code className="font-mono">backend/</code>.</li>
                  <li>Restart the backend. No accuracy figures appear here until a model has actually been trained and evaluated.</li>
                </ol>
              </div>
            )}
          </Card>
          <Card title={`Detection rules (${data.rules.length})`}>
            <ul className="space-y-4">
              {data.rules.map((r) => (
                <li key={r.id} className="rounded-xl border border-white/10 bg-white/[0.02] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-semibold text-white">{r.name}</h3>
                    <span className="text-xs text-muted"><span className="rounded bg-white/10 px-2 py-0.5">{r.category}</span> <span className="ml-2 font-mono">{data.alerts_by_rule[r.id] || 0} alerts so far</span></span>
                  </div>
                  <p className="mt-2 text-sm text-slate-300"><span className="text-muted">Fires when: </span>{r.logic}</p>
                  <p className="mt-1 text-sm text-slate-300"><span className="text-muted">Severity: </span>{r.severity}</p>
                  <p className="mt-1 text-sm text-slate-400"><span className="text-muted">Can misfire on: </span>{r.limits}</p>
                </li>))}
            </ul>
            <p className="mt-4 text-xs text-muted">Thresholds are generic defaults, not tuned to your network. Adjust <code className="font-mono">DetectionConfig</code> in <code className="font-mono">backend/app/detection/rules.py</code>.</p>
          </Card>
        </div>
      )}
    </>
  )
}
