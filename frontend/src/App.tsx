import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router'

import { useTenant } from './api/hooks'
import { SessionProvider, useSession } from './auth/session'
import { Loading, Logo } from './components/ui'
import { IncidentDetail } from './pages/IncidentDetail'
import { IncidentList } from './pages/IncidentList'
import { Login } from './pages/Login'
import { makeQueryClient } from './queryClient'

function TenantTag() {
  const tenant = useTenant()
  if (!tenant.data) return null
  return (
    <span className="tenant-tag" title="Organisation">
      {tenant.data.name}
      {tenant.data.dry_run && <span className="mode-tag">Dry run</span>}
    </span>
  )
}

function Shell() {
  const { session, loading, logout } = useSession()
  const { pathname } = useLocation()
  const onIncidents = pathname === '/' || pathname.startsWith('/incidents')
  if (loading) return <Loading what="Bastion" />
  if (!session) return <Login />
  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" className="brand">
            <Logo /> <span>Bastion</span>
          </Link>
          <nav className="mainnav" aria-label="Main">
            <NavLink to="/" className={() => (onIncidents ? 'active' : '')}>
              Incidents
            </NavLink>
          </nav>
          <TenantTag />
          <div className="who">
            <span className="who-id">
              {session.user.email} · {session.user.role}
            </span>
            <button type="button" className="btn small ghost" onClick={() => void logout()}>
              Log out
            </button>
          </div>
        </div>
      </header>
      <main className="app">
        <Routes>
          <Route path="/" element={<IncidentList />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </>
  )
}

export function App({ client }: { client?: QueryClient }) {
  const [queryClient] = useState(() => client ?? makeQueryClient())
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <SessionProvider>
          <Shell />
        </SessionProvider>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
