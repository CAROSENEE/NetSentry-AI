import Card from '../components/Card'
import EngineBanner from '../components/EngineBanner'
import PageHeader from '../components/PageHeader'

const STEPS = [
  ['Validate', 'Extension, magic bytes and size are checked. The file is saved to a private temp location, parsed as data (never executed) and deleted afterwards.'],
  ['Extract', 'Only packet metadata is kept: time, addresses, ports, protocol, size and TCP flags. Payloads are discarded.'],
  ['Detect with rules', 'Ten transparent rules examine scans, connection rates, floods, volume spikes and protocol oddities. Each alert records the numbers that triggered it.'],
  ['Classify with ML (optional)', 'If you trained a model on a public dataset, packets are grouped into flows and each flow is classified. ML alerts are labelled separately.'],
  ['Report', 'Statistics, alerts and recommendations are stored as summaries and exportable as PDF.'],
]
const MODES = [['Uploaded PCAP', 'Real captured traffic analysed offline.'], ['Live capture', 'Passive capture on an interface you authorised, admin only, opt-in via server settings.'],
  ['Simulated', 'Synthetic traffic made by the app for trying the detectors. Always labelled.'], ['ML prediction', 'Only present if a trained model is installed. Otherwise everything is rule-based.']]

export default function About() {
  return (
    <>
      <PageHeader title="About NetSentry AI" subtitle="Network intrusion detection and traffic analysis built with FastAPI, Scapy, scikit-learn and React." />
      <div className="space-y-5">
        <EngineBanner />
        <Card title="How an analysis works"><ol className="space-y-4">{STEPS.map(([t, d], i) => (
          <li key={t} className="flex gap-4"><span className="grid h-7 w-7 shrink-0 place-items-center rounded-full bg-neon/10 font-mono text-sm text-neon">{i + 1}</span><p className="text-sm text-slate-300"><span className="font-semibold text-white">{t}.</span> {d}</p></li>))}</ol></Card>
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="Data sources are never mixed up"><dl className="space-y-3">{MODES.map(([k, v]) => <div key={k}><dt className="font-semibold text-white">{k}</dt><dd className="text-sm text-slate-400">{v}</dd></div>)}</dl></Card>
          <Card title="Limitations"><ul className="list-disc space-y-2 pl-5 text-sm text-slate-300 marker:text-warn">
            <li>Metadata-only detection cannot see inside encrypted traffic or detect application-layer exploits.</li>
            <li>Rules use generic thresholds; authorised scanners, load tests and backups can trigger them.</li>
            <li>"Normal traffic" means "not part of a flagged flow", not "verified safe".</li>
            <li>ML features approximate those of public datasets, so performance on your traffic may differ from the training metrics.</li>
            <li>Analyse only networks you own or are authorised to monitor.</li></ul></Card>
        </div>
      </div>
    </>
  )
}
