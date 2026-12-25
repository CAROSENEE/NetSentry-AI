import { Navigate, Route, Routes } from 'react-router-dom'
import { GuestRoute, ProtectedRoute } from './components/Guards'
import AppLayout from './layouts/AppLayout'
import About from './pages/About'
import Admin from './pages/Admin'
import Alerts from './pages/Alerts'
import Analytics from './pages/Analytics'
import Analyzer from './pages/Analyzer'
import { Login, Register } from './pages/AuthPages'
import Dashboard from './pages/Dashboard'
import Detection from './pages/Detection'
import FirewallLab from './pages/FirewallLab'
import Landing from './pages/Landing'
import Monitor from './pages/Monitor'
import Reports from './pages/Reports'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<GuestRoute><Login /></GuestRoute>} />
      <Route path="/register" element={<GuestRoute><Register /></GuestRoute>} />
      <Route element={<ProtectedRoute><AppLayout /></ProtectedRoute>}>
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/monitor" element={<Monitor />} />
        <Route path="/analyzer" element={<Analyzer />} />
        <Route path="/analyzer/:id" element={<Analyzer />} />
        <Route path="/detection" element={<Detection />} />
        <Route path="/firewall" element={<FirewallLab />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/analytics" element={<Analytics />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/about" element={<About />} />
        <Route path="/admin" element={<ProtectedRoute admin><Admin /></ProtectedRoute>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
