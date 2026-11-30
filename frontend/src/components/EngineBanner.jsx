import { Cpu, Ruler } from 'lucide-react'
import { api } from '../services/api'
import { useAsync } from '../hooks/useAsync'

export default function EngineBanner() {
  const { data } = useAsync(() => api.detection(), [])
  if (!data) return null
  const e = data.engine
  return e.ml_available ? (
    <div className="flex items-start gap-2 rounded-xl border border-violet-400/30 bg-violet-400/10 px-4 py-2.5 text-sm text-violet-200">
      <Cpu className="mt-0.5 h-4 w-4 shrink-0" /> <span>Rules + ML: {e.model_name} (trained on {e.dataset}). ML alerts are labelled separately from rule alerts.</span>
    </div>
  ) : (
    <div className="flex items-start gap-2 rounded-xl border border-warn/30 bg-warn/10 px-4 py-2.5 text-sm text-warn">
      <Ruler className="mt-0.5 h-4 w-4 shrink-0" /> <span>Rule-based detection only. No ML model is installed, so nothing here is an ML prediction. See the Intrusion Detection page to enable one.</span>
    </div>
  )
}
