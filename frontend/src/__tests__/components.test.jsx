import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { vi } from 'vitest'
import { AlertDrawer, AlertTable } from '../components/AlertTable'
import { MethodBadge, SeverityBadge, SourceBadge } from '../components/Badges'
import { bytes, canWrite, captureFileProblem, duration, passwordProblem, truncate, validEmail } from '../services/format'

const alert = {
  id: 1, event_id: 'EVT-ABC123', analysis_id: 2, timestamp: '2026-11-26T10:00:00Z', src_ip: '203.0.113.5', dst_ip: '192.0.2.10', protocol: 'TCP/UDP',
  category: 'Port Scanning', severity: 'High', reason: 'Probed 42 ports in 6 seconds.', status: 'New', detection_method: 'rule', rule_id: 'port_scan_vertical',
  source_type: 'simulated', evidence: { distinct_ports: 42, window_seconds: 10 }, updated_at: '2026-11-26T10:00:00Z',
}

describe('badges make data provenance explicit', () => {
  it('labels simulated, pcap and live sources', () => {
    render(<><SourceBadge value="simulated" /><SourceBadge value="pcap" /><SourceBadge value="live" /></>)
    expect(screen.getByText('Simulated')).toBeInTheDocument(); expect(screen.getByText('Uploaded PCAP')).toBeInTheDocument(); expect(screen.getByText('Live capture')).toBeInTheDocument()
  })
  it('distinguishes rule-based from ML', () => {
    render(<><MethodBadge value="rule" /><MethodBadge value="ml" /></>)
    expect(screen.getByText('Rule-based')).toBeInTheDocument(); expect(screen.getByText('ML model')).toBeInTheDocument()
  })
  it('shows severity text, not just colour', () => {
    render(<SeverityBadge value="Critical" />)
    expect(screen.getByText('Critical')).toBeInTheDocument()
  })
})

describe('alert table and drawer', () => {
  it('lists the required alert fields and opens on click', async () => {
    const onSelect = vi.fn()
    render(<AlertTable alerts={[alert]} onSelect={onSelect} />)
    const row = screen.getByRole('row', { name: /EVT-ABC123/ })
    for (const t of ['EVT-ABC123', '203.0.113.5', '192.0.2.10', 'TCP/UDP', 'Port Scanning', 'High', 'New']) expect(within(row).getByText(t)).toBeInTheDocument()
    await userEvent.click(row)
    expect(onSelect).toHaveBeenCalledWith(alert)
  })
  it('shows an empty state', () => {
    render(<AlertTable alerts={[]} />)
    expect(screen.getByText(/no alerts/i)).toBeInTheDocument()
  })
  it('drawer shows reason + evidence and lets analysts change status', async () => {
    const onStatus = vi.fn().mockResolvedValue()
    render(<AlertDrawer alert={alert} onClose={() => {}} onStatus={onStatus} canEdit />)
    expect(screen.getByText('Probed 42 ports in 6 seconds.')).toBeInTheDocument(); expect(screen.getByText('42')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Resolved' }))
    expect(onStatus).toHaveBeenCalledWith(alert, 'Resolved')
  })
  it('drawer is read-only for viewers', () => {
    render(<AlertDrawer alert={alert} onClose={() => {}} onStatus={vi.fn()} canEdit={false} />)
    expect(screen.queryByRole('button', { name: 'Resolved' })).not.toBeInTheDocument(); expect(screen.getByText(/read-only/i)).toBeInTheDocument()
  })
})

describe('helpers', () => {
  it('validates capture files client-side', () => {
    const f = (name, size = 100) => ({ name, size })
    expect(captureFileProblem(null)).toBeTruthy()
    expect(captureFileProblem(f('x.exe'))).toMatch(/only/i)
    expect(captureFileProblem(f('x.pcap', 0))).toMatch(/empty/i)
    expect(captureFileProblem(f('x.pcap', 30 * 1024 * 1024))).toMatch(/larger/i)
    for (const ok of ['a.pcap', 'A.PCAPNG', 'b.cap']) expect(captureFileProblem(f(ok))).toBe('')
  })
  it('formats values and roles', () => {
    expect(bytes(1536)).toBe('1.5 KB'); expect(duration(0.25)).toBe('250 ms'); expect(duration(90)).toBe('90.0 s'); expect(truncate('abcdef', 4)).toBe('abc…')
    expect(validEmail('a@b.co')).toBe(true); expect(validEmail('nope')).toBe(false); expect(passwordProblem('Passw0rd123')).toBe('')
    expect(canWrite({ role: 'analyst' })).toBe(true); expect(canWrite({ role: 'admin' })).toBe(true); expect(canWrite({ role: 'viewer' })).toBe(false)
  })
})
