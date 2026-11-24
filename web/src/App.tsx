import { useEffect, useState } from 'react'
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { hasAccessToken, restoreSession } from './api/client'
import Layout from './components/Layout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Events from './pages/Events'
import Alerts from './pages/Alerts'
import SearchPage from './pages/SearchPage'
import Agents from './pages/Agents'
import AgentDetail from './pages/AgentDetail'
import Groups from './pages/Groups'
import Policies from './pages/Policies'
import Fingerprints from './pages/Fingerprints'
import Rollouts from './pages/Rollouts'
import Reports from './pages/Reports'
import Users from './pages/Users'
import Settings from './pages/Settings'
import Profile from './pages/Profile'
import SystemHealth from './pages/SystemHealth'
import Performance from './pages/Performance'

const qc = new QueryClient({
  defaultOptions: { queries: { retry: 1, staleTime: 10_000 } },
})

const SCREEN_PATH: Record<string, string> = {
  dashboard: '/', events: '/events', alerts: '/alerts', search: '/search',
  agents: '/agents', groups: '/groups', policies: '/policies', fingerprints: '/fingerprints',
  rollouts: '/rollouts', reports: '/reports', users: '/users', system: '/system', settings: '/settings',
}

function ProtectedRoute({ children, screen }: { children: React.ReactNode; screen?: string }) {
  if (!hasAccessToken()) return <Navigate to="/login" replace />

  const role = localStorage.getItem('dlp_role')
  let screens: string[]
  try { screens = JSON.parse(localStorage.getItem('dlp_screens') ?? '[]') } catch { screens = [] }

  
  if (screen && role !== 'admin' && !screens.includes(screen)) {
    const fallback = screens.length > 0 ? (SCREEN_PATH[screens[0]] ?? '/alerts') : '/alerts'
    return <Navigate to={fallback} replace />
  }
  return <Layout>{children}</Layout>
}

export default function App() {
  // Access token bellekte olduğundan açılışta refresh cookie'siyle geri kurulur; bitene dek rota çizilmez.
  const [ready, setReady] = useState(false)
  useEffect(() => { restoreSession().finally(() => setReady(true)) }, [])
  if (!ready) return null
  return (
    <QueryClientProvider client={qc}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/"           element={<ProtectedRoute screen="dashboard"><Dashboard /></ProtectedRoute>} />
          <Route path="/events"     element={<ProtectedRoute screen="events"><Events /></ProtectedRoute>} />
          <Route path="/alerts"     element={<ProtectedRoute screen="alerts"><Alerts /></ProtectedRoute>} />
          <Route path="/search"     element={<ProtectedRoute screen="search"><SearchPage /></ProtectedRoute>} />
          <Route path="/agents"     element={<ProtectedRoute screen="agents"><Agents /></ProtectedRoute>} />
          <Route path="/agents/:id" element={<ProtectedRoute screen="agents"><AgentDetail /></ProtectedRoute>} />
          <Route path="/groups"     element={<ProtectedRoute screen="groups"><Groups /></ProtectedRoute>} />
          <Route path="/policies"   element={<ProtectedRoute screen="policies"><Policies /></ProtectedRoute>} />
          <Route path="/fingerprints" element={<ProtectedRoute screen="fingerprints"><Fingerprints /></ProtectedRoute>} />
          <Route path="/rollouts"   element={<ProtectedRoute screen="rollouts"><Rollouts /></ProtectedRoute>} />
          <Route path="/reports"    element={<ProtectedRoute screen="reports"><Reports /></ProtectedRoute>} />
          <Route path="/users"      element={<ProtectedRoute screen="users"><Users /></ProtectedRoute>} />
          <Route path="/profile"    element={<ProtectedRoute><Profile /></ProtectedRoute>} />
          <Route path="/settings"   element={<ProtectedRoute screen="settings"><Settings /></ProtectedRoute>} />
          <Route path="/system"     element={<ProtectedRoute screen="system"><SystemHealth /></ProtectedRoute>} />
          <Route path="/performance" element={<ProtectedRoute screen="performance"><Performance /></ProtectedRoute>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  )
}

