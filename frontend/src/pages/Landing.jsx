import { Link } from 'react-router-dom'
import { Bell, FileText, ShieldHalf, UploadCloud } from 'lucide-react'
import Logo from '../components/Logo'
import { useAuth } from '../context/AuthContext'

// Illustration only: hand-drawn sample, NOT real data.
const SERIES = [8, 9, 7, 10, 8, 9, 11, 9, 8, 10, 9, 8, 74, 12, 9, 8, 10, 9, 8, 9]

function Illustration() {
  const w = 640, h = 220, max = 80
  const pts = SERIES.map((v, i) => [20 + (i * (w - 40)) / (SERIES.length - 1), h - 30 - (v / max) * (h - 70)])
  const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
  const [sx, sy] = pts[12]
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full" role="img" aria-label="Illustration: packets per second with one sharp spike labelled as a port scan">
      <path d={`${line} L${w - 20},${h - 30} L20,${h - 30} Z`} fill="rgba(89,255,180,0.08)" />
      <path d={line} fill="none" stroke="#59FFB4" strokeWidth="2" strokeLinejoin="round" />
      <line x1="20" y1={h - 30} x2={w - 20} y2={h - 30} stroke="rgba(255,255,255,0.15)" />
      <circle cx={sx} cy={sy} r="5" fill="#FF4D6D" />
      <line x1={sx} y1={sy - 8} x2={sx} y2="22" stroke="#FF4D6D" strokeDasharray="3 3" />
      <text x={sx + 10} y="30" fill="#FF8A8A" fontSize="13" fontWeight="600">One host touched 42 ports in 6 seconds</text>
      <text x={sx + 10} y="48" fill="#8394A8" fontSize="12">Rule: port scan (20+ ports within 10 s)</text>
    </svg>
  )
}

const FEATURES = [
  { icon: UploadCloud, title: 'Analyse a capture', body: 'Drop in a PCAP or PCAPNG file. Packets are parsed for headers only, summarised, and the file is deleted after analysis.' },
  { icon: ShieldHalf, title: 'Rules you can read', body: 'Port scans, brute-force attempts, floods, volume spikes and odd protocol behaviour are flagged with the numbers that triggered them.' },
  { icon: Bell, title: 'Work the alerts', body: 'Each event has a severity, evidence and a status you can move from New to Resolved or False Positive.' },
  { icon: FileText, title: 'Report it', body: 'Export a PDF for any analysis, or a summary across everything you have investigated.' },
]

export default function Landing() {
  const { user } = useAuth()
  return (
    <div className="min-h-full">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-5 py-5">
        <Logo />
        <nav className="flex items-center gap-2">
          {user ? <Link to="/dashboard" className="btn-primary">Open dashboard</Link> : (<><Link to="/login" className="btn-ghost">Sign in</Link><Link to="/register" className="btn-primary">Get started</Link></>)}
        </nav>
      </header>
      <section className="mx-auto max-w-6xl px-5 pb-16 pt-12 sm:pt-20">
        <h1 className="max-w-3xl text-4xl font-extrabold leading-[1.08] tracking-tight text-white sm:text-6xl">See what your network was doing, and who was probing it.</h1>
        <p className="mt-5 max-w-xl text-lg text-slate-400">NetSentry AI turns packet captures into protocol statistics, top talkers and explained security alerts. Every alert tells you why it fired.</p>
        <div className="glass mt-12 max-w-4xl p-6 sm:p-8">
          <p className="mb-4 text-sm text-muted">Illustration of how a rule reads traffic (hand-drawn sample, not real data)</p>
          <Illustration />
        </div>
        <div className="mt-10 flex flex-wrap gap-3">
          <Link to={user ? '/analyzer' : '/register'} className="btn-primary px-6 py-3 text-base">Analyse a capture</Link>
          <a href="#what" className="btn-ghost px-6 py-3 text-base">What you get</a>
        </div>
      </section>
      <section id="what" className="mx-auto max-w-6xl px-5 pb-20">
        <div className="grid gap-x-12 gap-y-8 sm:grid-cols-2">
          {FEATURES.map(({ icon: Icon, title, body }) => (
            <div key={title} className="flex gap-4">
              <span className="grid h-11 w-11 shrink-0 place-items-center rounded-xl bg-neon/10 text-neon"><Icon className="h-5 w-5" /></span>
              <div><h2 className="font-semibold text-white">{title}</h2><p className="mt-1 text-sm leading-relaxed text-slate-400">{body}</p></div>
            </div>
          ))}
        </div>
        <p className="mt-12 max-w-2xl text-sm text-muted">Analyse only traffic you own or are authorised to inspect. Detections can be false positives or false negatives and are not proof of an attack.</p>
      </section>
    </div>
  )
}
