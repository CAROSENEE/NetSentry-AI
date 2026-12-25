import { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { BarChart3, Bell, FileText, Info, LayoutDashboard, LogOut, Menu, Radio, Shield, ShieldHalf, UserCog, UploadCloud, X } from 'lucide-react'
import Logo from '../components/Logo'
import { useAuth } from '../context/AuthContext'

const NAV = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/monitor', label: 'Network Monitor', icon: Radio },
  { to: '/analyzer', label: 'PCAP Analyzer', icon: UploadCloud },
  { to: '/detection', label: 'Intrusion Detection', icon: ShieldHalf },
  { to: '/firewall', label: 'Firewall Policy Lab', icon: Shield },
  { to: '/alerts', label: 'Security Alerts', icon: Bell },
  { to: '/analytics', label: 'Analytics', icon: BarChart3 },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/admin', label: 'Admin Panel', icon: UserCog, admin: true },
  { to: '/about', label: 'About Project', icon: Info },
]

export default function AppLayout() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const signOut = async () => { await logout(); navigate('/') }

  const sidebar = (
    <nav className="flex h-full flex-col gap-1 p-4" aria-label="Main">
      <div className="mb-6 px-2 pt-1"><Logo /></div>
      {NAV.filter((n) => !n.admin || user?.role === 'admin').map(({ to, label, icon: Icon }) => (
        <NavLink key={to} to={to} onClick={() => setOpen(false)}
          className={({ isActive }) => `flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors ${isActive ? 'bg-neon/10 text-neon ring-1 ring-neon/25' : 'text-slate-400 hover:bg-white/5 hover:text-white'}`}>
          <Icon className="h-[18px] w-[18px]" /> {label}
        </NavLink>
      ))}
      <div className="mt-auto rounded-xl border border-white/10 bg-white/[0.03] p-3">
        <div className="flex items-center justify-between gap-2"><span className="truncate text-sm font-semibold text-white">{user?.username}</span>
          <span className="rounded bg-cyan2/15 px-1.5 py-0.5 text-xs text-cyan2">{user?.role}</span></div>
        <div className="truncate text-xs text-muted">{user?.email}</div>
        <button onClick={signOut} className="mt-3 flex w-full items-center justify-center gap-2 rounded-lg border border-white/10 py-2 text-sm text-slate-300 hover:bg-white/10"><LogOut className="h-4 w-4" /> Log out</button>
      </div>
    </nav>
  )

  return (
    <div className="min-h-full lg:flex">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 overflow-y-auto border-r border-white/10 bg-ink-950/70 backdrop-blur-md lg:block">{sidebar}</aside>
      <header className="sticky top-0 z-20 flex items-center justify-between border-b border-white/10 bg-ink-950/80 px-4 py-3 backdrop-blur-md lg:hidden">
        <Logo />
        <button onClick={() => setOpen(true)} aria-label="Open menu" className="rounded-lg p-2 text-slate-300 hover:bg-white/10"><Menu className="h-5 w-5" /></button>
      </header>
      {open && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 overflow-y-auto border-r border-white/10 bg-ink-900">
            <button onClick={() => setOpen(false)} aria-label="Close menu" className="absolute right-3 top-3 rounded-lg p-2 text-slate-300 hover:bg-white/10"><X className="h-5 w-5" /></button>
            {sidebar}
          </aside>
        </div>
      )}
      <main className="w-full px-4 py-6 sm:px-8 lg:ml-64 lg:py-8"><div className="mx-auto max-w-6xl"><Outlet /></div></main>
    </div>
  )
}
