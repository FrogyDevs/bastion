import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router'

import { SessionProvider, useSession } from './auth/session'
import { Loading } from './components/ui'
import { IncidentDetail } from './pages/IncidentDetail'
import { IncidentList } from './pages/IncidentList'
import { Login } from './pages/Login'
import { makeQueryClient } from './queryClient'

function Shell() {
  const { session, loading, logout } = useSession()
  if (loading) return <Loading what="Bastion" />
  if (!session) return <Login />
  return (
    <>
      <header className="topbar">
        <Link to="/" className="brand">
          <span className="logo" aria-hidden="true">◆</span> Bastion
        </Link>
        <div className="who">
          <span className="muted">
            {session.user.email} · {session.user.role}
          </span>
          <button type="button" className="btn small" onClick={() => void logout()}>
            Log out
          </button>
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
