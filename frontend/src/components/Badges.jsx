import { Cpu, FlaskConical, Radio, FileUp, Ruler } from 'lucide-react'
import { SEV_CLASS, SEV_HEX, SOURCE_LABEL } from '../services/format'

export function SeverityBadge({ value }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${SEV_CLASS[value]}`}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEV_HEX[value] }} aria-hidden="true" />{value}
    </span>
  )
}

const STATUS_CLASS = {
  New: 'text-cyan2 border-cyan2/40 bg-cyan2/10', Investigating: 'text-warn border-warn/40 bg-warn/10',
  Resolved: 'text-neon border-neon/40 bg-neon/10', 'False Positive': 'text-muted border-white/20 bg-white/5',
}
export const StatusBadge = ({ value }) => <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${STATUS_CLASS[value]}`}>{value}</span>

/** Source type must always be visible so simulated data is never mistaken for real traffic. */
export function SourceBadge({ value }) {
  const map = {
    pcap: ['text-cyan2 border-cyan2/40 bg-cyan2/10', FileUp], live: ['text-neon border-neon/40 bg-neon/10', Radio],
    simulated: ['text-warn border-dashed border-warn/60 bg-warn/10', FlaskConical],
  }
  const [cls, Icon] = map[value] || map.pcap
  return <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold ${cls}`}><Icon className="h-3 w-3" />{SOURCE_LABEL[value] || value}</span>
}

export function MethodBadge({ value }) {
  const ml = value === 'ml'
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-semibold ${ml ? 'border-violet-400/40 bg-violet-400/10 text-violet-300' : 'border-white/15 bg-white/5 text-slate-300'}`}>
      {ml ? <Cpu className="h-3 w-3" /> : <Ruler className="h-3 w-3" />}{ml ? 'ML model' : 'Rule-based'}
    </span>
  )
}
