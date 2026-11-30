import { Radar } from 'lucide-react'

export default function Logo({ size = 'md' }) {
  const big = size === 'lg'
  return (
    <span className="inline-flex items-center gap-2.5 font-extrabold tracking-tight text-white">
      <span className={`grid place-items-center rounded-xl bg-neon/10 ring-1 ring-neon/40 ${big ? 'h-11 w-11' : 'h-9 w-9'}`}>
        <Radar className={`text-neon ${big ? 'h-6 w-6' : 'h-5 w-5'}`} />
      </span>
      <span className={big ? 'text-2xl' : 'text-lg'}>NetSentry <span className="text-neon">AI</span></span>
    </span>
  )
}
