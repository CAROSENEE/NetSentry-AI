import { X } from 'lucide-react'
import { useState } from 'react'
import { MethodBadge, SeverityBadge, SourceBadge, StatusBadge } from './Badges'
import { ErrorBox } from './States'
import { STATUSES, formatDate, truncate } from '../services/format'

export function AlertTable({ alerts, onSelect, compact = false }) {
  if (!alerts.length) return <p className="py-8 text-center text-sm text-muted">No alerts to show.</p>
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[860px]">
        <thead>
          <tr className="border-b border-white/10">
            {['Event ID', 'Time', 'Source', 'Destination', 'Protocol', 'Category', 'Severity', 'Status', ...(compact ? [] : ['Reason'])].map((h) => <th key={h} className="th">{h}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y divide-white/5">
          {alerts.map((a) => (
            <tr key={a.id} className="cursor-pointer hover:bg-white/[0.04]" onClick={() => onSelect?.(a)} tabIndex={0}
              onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && onSelect?.(a)} aria-label={`Open alert ${a.event_id}`}>
              <td className="td font-mono text-xs text-neon">{a.event_id}</td>
              <td className="td whitespace-nowrap text-xs text-muted">{formatDate(a.timestamp)}</td>
              <td className="td font-mono text-xs">{a.src_ip}</td>
              <td className="td font-mono text-xs">{a.dst_ip}</td>
              <td className="td text-xs">{a.protocol}</td>
              <td className="td whitespace-nowrap text-xs">{a.category}</td>
              <td className="td"><SeverityBadge value={a.severity} /></td>
              <td className="td"><StatusBadge value={a.status} /></td>
              {!compact && <td className="td max-w-[280px] text-xs text-slate-400" title={a.reason}>{truncate(a.reason, 70)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function AlertDrawer({ alert, onClose, onStatus, canEdit }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  if (!alert) return null
  const change = async (status) => {
    setBusy(true); setError('')
    try { await onStatus(alert, status) } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  const fields = [['Event ID', alert.event_id], ['Event time', formatDate(alert.timestamp)], ['Source IP', alert.src_ip], ['Destination IP', alert.dst_ip],
    ['Protocol', alert.protocol], ['Attack category', alert.category], ['Rule / model', alert.rule_id]]
  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label={`Alert ${alert.event_id}`}>
      <div className="absolute inset-0 bg-black/60" onClick={onClose} />
      <aside className="relative h-full w-full max-w-lg overflow-y-auto border-l border-white/10 bg-ink-800 p-6">
        <button onClick={onClose} aria-label="Close" className="absolute right-4 top-4 rounded-lg p-2 text-slate-300 hover:bg-white/10"><X className="h-5 w-5" /></button>
        <h2 className="pr-10 text-xl font-bold text-white">Security event</h2>
        <div className="mt-3 flex flex-wrap items-center gap-2"><SeverityBadge value={alert.severity} /><StatusBadge value={alert.status} /><SourceBadge value={alert.source_type} /><MethodBadge value={alert.detection_method} /></div>
        <dl className="mt-5 grid grid-cols-2 gap-3">
          {fields.map(([k, v]) => <div key={k} className="rounded-lg bg-white/[0.04] px-3 py-2"><dt className="text-xs text-muted">{k}</dt><dd className="break-all font-mono text-sm text-white">{v}</dd></div>)}
        </dl>
        <h3 className="mb-1 mt-6 font-semibold text-white">Why it was flagged</h3>
        <p className="text-sm leading-relaxed text-slate-300">{alert.reason}</p>
        <h3 className="mb-2 mt-6 font-semibold text-white">Evidence</h3>
        <dl className="space-y-1 text-sm">
          {Object.entries(alert.evidence).map(([k, v]) => (
            <div key={k} className="flex justify-between gap-4 border-b border-white/5 py-1"><dt className="text-muted">{k.replace(/_/g, ' ')}</dt><dd className="break-all text-right font-mono text-slate-200">{Array.isArray(v) ? v.join(', ') : String(v)}</dd></div>
          ))}
        </dl>
        <h3 className="mb-2 mt-6 font-semibold text-white">Status</h3>
        {canEdit ? (
          <div className="flex flex-wrap gap-2" role="group" aria-label="Set status">
            {STATUSES.map((s) => (
              <button key={s} disabled={busy || s === alert.status} onClick={() => change(s)} aria-pressed={s === alert.status}
                className={`rounded-lg border px-3 py-1.5 text-sm ${s === alert.status ? 'border-neon/50 bg-neon/10 text-neon' : 'border-white/15 text-slate-300 hover:bg-white/10'} disabled:cursor-default`}>{s}</button>
            ))}
          </div>
        ) : <p className="text-sm text-muted">Your role is read-only, so status cannot be changed.</p>}
        <div className="mt-3"><ErrorBox message={error} /></div>
        <p className="mt-6 text-xs text-muted">Detections can be false positives. Confirm against expected activity before acting.</p>
      </aside>
    </div>
  )
}
