import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { vi } from 'vitest'
import { ProtectedRoute } from '../components/Guards'
import { AuthProvider } from '../context/AuthContext'
import Analyzer from '../pages/Analyzer'
import { Login, Register } from '../pages/AuthPages'
import { api } from '../services/api'

const wrap = (ui, path = '/') => render(<MemoryRouter initialEntries={[path]}><AuthProvider>{ui}</AuthProvider></MemoryRouter>)
const asUser = (role) => { localStorage.setItem('ns_token', 't'); vi.spyOn(api, 'me').mockResolvedValue({ id: 1, username: 'u', email: 'u@x.co', role }) }

beforeEach(() => { localStorage.clear(); vi.restoreAllMocks() })

describe('auth', () => {
  it('login validates before calling the API', async () => {
    const spy = vi.spyOn(api, 'login')
    wrap(<Login />)
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }))
    expect(await screen.findByText(/valid email/i)).toBeInTheDocument(); expect(spy).not.toHaveBeenCalled()
  })
  it('login shows server errors and stores the token on success', async () => {
    vi.spyOn(api, 'login').mockRejectedValueOnce(new Error('Incorrect email or password.'))
    wrap(<Routes><Route path="/" element={<Login />} /><Route path="/dashboard" element={<p>dash</p>} /></Routes>)
    await userEvent.type(screen.getByLabelText('Email'), 'a@b.co'); await userEvent.type(screen.getByLabelText('Password'), 'wrongpass1')
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Incorrect email or password.')
    api.login.mockResolvedValueOnce({ access_token: 'tok', user: { id: 1, username: 'a', role: 'analyst' } })
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }))
    await waitFor(() => expect(localStorage.getItem('ns_token')).toBe('tok')); expect(await screen.findByText('dash')).toBeInTheDocument()
  })
  it('register enforces password strength', async () => {
    const spy = vi.spyOn(api, 'register')
    wrap(<Register />)
    await userEvent.type(screen.getByLabelText('Email'), 'a@b.co'); await userEvent.type(screen.getByLabelText('Username'), 'alice'); await userEvent.type(screen.getByLabelText('Password'), 'onlyletters')
    await userEvent.click(screen.getByRole('button', { name: /create account/i }))
    expect(await screen.findByText(/letter and one number/i)).toBeInTheDocument(); expect(spy).not.toHaveBeenCalled()
  })
})

describe('route protection and RBAC', () => {
  it('redirects anonymous users', async () => {
    wrap(<Routes><Route path="/s" element={<ProtectedRoute><p>secret</p></ProtectedRoute>} /><Route path="/login" element={<p>login page</p>} /></Routes>, '/s')
    expect(await screen.findByText('login page')).toBeInTheDocument(); expect(screen.queryByText('secret')).not.toBeInTheDocument()
  })
  it('keeps non-admins out of admin routes', async () => {
    asUser('analyst')
    wrap(<Routes><Route path="/admin" element={<ProtectedRoute admin><p>admin only</p></ProtectedRoute>} /><Route path="/dashboard" element={<p>dash</p>} /></Routes>, '/admin')
    expect(await screen.findByText('dash')).toBeInTheDocument(); expect(screen.queryByText('admin only')).not.toBeInTheDocument()
  })
  it('lets admins in', async () => {
    asUser('admin')
    wrap(<Routes><Route path="/admin" element={<ProtectedRoute admin><p>admin only</p></ProtectedRoute>} /></Routes>, '/admin')
    expect(await screen.findByText('admin only')).toBeInTheDocument()
  })
})

describe('PCAP analyzer', () => {
  const setup = (role) => {
    asUser(role)
    vi.spyOn(api, 'detection').mockResolvedValue({ engine: { ml_available: false }, rules: [], alerts_by_rule: {} })
    vi.spyOn(api, 'analyses').mockResolvedValue([])
    wrap(<Routes><Route path="/analyzer" element={<Analyzer />} /></Routes>, '/analyzer')
  }
  it('rejects wrong file types without calling the server', async () => {
    setup('analyst')
    const upload = vi.spyOn(api, 'uploadPcap')
    const input = await screen.findByLabelText('Capture file')
    await userEvent.upload(input, new File(['x'], 'malware.exe'), { applyAccept: false })
    expect(await screen.findByRole('alert')).toHaveTextContent(/only .pcap/i)
    expect(screen.getByRole('button', { name: /analyse capture/i })).toBeEnabled()
    await userEvent.click(screen.getByRole('button', { name: /analyse capture/i }))
    expect(upload).not.toHaveBeenCalled()
  })
  it('viewers cannot upload', async () => {
    setup('viewer')
    expect(await screen.findByText(/read-only/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /analyse capture/i })).toBeDisabled()
  })
})
