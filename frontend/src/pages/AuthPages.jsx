import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import Logo from '../components/Logo'
import { ErrorBox } from '../components/States'
import { useAuth } from '../context/AuthContext'
import { passwordProblem, validEmail } from '../services/format'

function Shell({ title, subtitle, children, footer }) {
  return (
    <div className="grid min-h-full place-items-center px-4 py-10">
      <div className="w-full max-w-md">
        <Link to="/" className="mb-8 flex justify-center"><Logo size="lg" /></Link>
        <div className="glass p-7">
          <h1 className="text-xl font-bold text-white">{title}</h1>
          <p className="mb-6 mt-1 text-sm text-muted">{subtitle}</p>
          {children}
        </div>
        <p className="mt-5 text-center text-sm text-muted">{footer}</p>
      </div>
    </div>
  )
}

function Field({ id, label, error, ...props }) {
  return (
    <div>
      <label htmlFor={id} className="label">{label}</label>
      <input id={id} className="input" aria-invalid={!!error} aria-describedby={error ? `${id}-err` : undefined} {...props} />
      {error && <p id={`${id}-err`} className="mt-1 text-xs text-danger">{error}</p>}
    </div>
  )
}

export function Login() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const from = useLocation().state?.from || '/dashboard'
  const [form, setForm] = useState({ email: '', password: '' })
  const [errors, setErrors] = useState({})
  const [serverError, setServerError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e) => {
    e.preventDefault()
    const errs = {}
    if (!validEmail(form.email)) errs.email = 'Enter a valid email address.'
    if (!form.password) errs.password = 'Enter your password.'
    setErrors(errs); setServerError('')
    if (Object.keys(errs).length) return
    setBusy(true)
    try { await login(form.email.trim(), form.password); navigate(from, { replace: true }) }
    catch (err) { setServerError(err.message) } finally { setBusy(false) }
  }

  return (
    <Shell title="Welcome back" subtitle="Sign in to your monitoring console." footer={<>No account yet? <Link to="/register" className="font-semibold text-neon">Create one</Link></>}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <ErrorBox message={serverError} />
        <Field id="email" label="Email" type="email" autoComplete="email" value={form.email} error={errors.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        <Field id="password" label="Password" type="password" autoComplete="current-password" value={form.password} error={errors.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        <button className="btn-primary w-full" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </Shell>
  )
}

export function Register() {
  const { register } = useAuth()
  const navigate = useNavigate()
  const [form, setForm] = useState({ email: '', username: '', password: '' })
  const [errors, setErrors] = useState({})
  const [serverError, setServerError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e) => {
    e.preventDefault()
    const errs = {}
    if (!validEmail(form.email)) errs.email = 'Enter a valid email address.'
    if (!/^[A-Za-z0-9_.-]{3,30}$/.test(form.username)) errs.username = '3-30 characters: letters, numbers, dot, dash or underscore.'
    const pw = passwordProblem(form.password)
    if (pw) errs.password = pw
    setErrors(errs); setServerError('')
    if (Object.keys(errs).length) return
    setBusy(true)
    try { await register(form.email.trim(), form.username.trim(), form.password); navigate('/dashboard', { replace: true }) }
    catch (err) { setServerError(err.message) } finally { setBusy(false) }
  }

  return (
    <Shell title="Create your account" subtitle="Start analysing network traffic in minutes." footer={<>Already registered? <Link to="/login" className="font-semibold text-neon">Sign in</Link></>}>
      <form onSubmit={submit} className="space-y-4" noValidate>
        <ErrorBox message={serverError} />
        <Field id="email" label="Email" type="email" autoComplete="email" value={form.email} error={errors.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        <Field id="username" label="Username" autoComplete="username" value={form.username} error={errors.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />
        <Field id="password" label="Password" type="password" autoComplete="new-password" value={form.password} error={errors.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
        <button className="btn-primary w-full" disabled={busy}>{busy ? 'Creating account…' : 'Create account'}</button>
      </form>
    </Shell>
  )
}
