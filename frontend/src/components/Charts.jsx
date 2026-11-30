import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { CHART_COLORS, SEVERITIES, SEV_HEX, formatClock, formatDay, num } from '../services/format'

const tip = {
  contentStyle: { background: '#0D1520', border: '1px solid rgba(255,255,255,0.12)', borderRadius: 12, color: '#E6EDF3', fontSize: 12 },
  itemStyle: { color: '#E6EDF3' }, cursor: { fill: 'rgba(255,255,255,0.04)' },
}
const axis = { stroke: '#8394A8', fontSize: 11, tickLine: false, axisLine: false }
const legend = { iconType: 'circle', wrapperStyle: { fontSize: 12, color: '#8394A8' } }
const Empty = ({ text = 'No data yet.' }) => <p className="grid h-[240px] place-items-center text-sm text-muted">{text}</p>

export function ProtocolDistribution({ protocols, height = 240 }) {
  const data = Object.entries(protocols || {}).map(([name, value]) => ({ name, value }))
  if (!data.length) return <Empty />
  return (
    <ResponsiveContainer width="100%" height={height}>
      <PieChart>
        <Pie data={data} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={3} stroke="none">
          {data.map((d, i) => <Cell key={d.name} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
        </Pie>
        <Tooltip {...tip} formatter={(v) => num(v)} /><Legend {...legend} />
      </PieChart>
    </ResponsiveContainer>
  )
}

export function TrafficTimeline({ timeline, bucketSeconds = 1, height = 260 }) {
  if (!timeline?.length) return <Empty text="No traffic timeline yet. Analyse a capture first." />
  const data = timeline.map((p) => ({ ...p, label: formatClock(p.t), normal: p.packets - p.flagged }))
  return (
    <>
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={data} margin={{ left: -10, right: 8, top: 8 }}>
          <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
          <XAxis dataKey="label" {...axis} minTickGap={40} /><YAxis {...axis} tickFormatter={num} />
          <Tooltip {...tip} formatter={(v) => num(v)} /><Legend {...legend} />
          <Area type="monotone" dataKey="normal" name="Not flagged" stackId="1" stroke="#59FFB4" fill="#59FFB4" fillOpacity={0.2} />
          <Area type="monotone" dataKey="flagged" name="In flagged flows" stackId="1" stroke="#FF4D6D" fill="#FF4D6D" fillOpacity={0.35} />
        </AreaChart>
      </ResponsiveContainer>
      <p className="mt-1 text-xs text-muted">Packets per {bucketSeconds}s interval.</p>
    </>
  )
}

export function CategoryBars({ byCategory, height = 240 }) {
  const data = Object.entries(byCategory || {}).map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value)
  if (!data.length) return <Empty text="No alerts yet." />
  return (
    <ResponsiveContainer width="100%" height={Math.max(height - 40, data.length * 42)}>
      <BarChart data={data} layout="vertical" margin={{ left: 8, right: 16 }}>
        <XAxis type="number" allowDecimals={false} {...axis} /><YAxis type="category" dataKey="name" width={150} {...axis} />
        <Tooltip {...tip} formatter={(v) => [v, 'Alerts']} />
        <Bar dataKey="value" fill="#59FFB4" radius={[0, 6, 6, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}

export function SeverityBars({ bySeverity, height = 240 }) {
  const data = SEVERITIES.map((s) => ({ name: s, value: bySeverity?.[s] || 0 }))
  if (!data.some((d) => d.value)) return <Empty text="No alerts yet." />
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ left: -20, right: 8, top: 8 }}>
        <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
        <XAxis dataKey="name" {...axis} /><YAxis allowDecimals={false} {...axis} />
        <Tooltip {...tip} formatter={(v) => [v, 'Alerts']} />
        <Bar dataKey="value" radius={[6, 6, 0, 0]}>{data.map((d) => <Cell key={d.name} fill={SEV_HEX[d.name]} />)}</Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

export function DailyBars({ daily, keys, height = 240 }) {
  const data = (daily || []).map((d) => ({ ...d, label: formatDay(d.date) }))
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ left: -20, right: 8, top: 8 }}>
        <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
        <XAxis dataKey="label" {...axis} interval="preserveStartEnd" /><YAxis allowDecimals={false} {...axis} />
        <Tooltip {...tip} /><Legend {...legend} />
        {keys.map(([k, name, color]) => <Bar key={k} dataKey={k} name={name} fill={color} radius={[4, 4, 0, 0]} />)}
      </BarChart>
    </ResponsiveContainer>
  )
}

export function Histogram({ data, height = 220 }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ left: -15, right: 8, top: 8 }}>
        <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
        <XAxis dataKey="range" {...axis} /><YAxis {...axis} tickFormatter={num} />
        <Tooltip {...tip} formatter={(v) => [num(v), 'Packets']} labelFormatter={(l) => `${l} bytes`} />
        <Bar dataKey="count" fill="#4DD8E8" radius={[4, 4, 0, 0]} />
      </BarChart>
    </ResponsiveContainer>
  )
}
