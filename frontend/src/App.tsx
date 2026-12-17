import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { BrowserRouter, Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router'

import { useTenant } from './api/hooks'
import { SessionProvider, useSession } from './auth/session'
import { Loading, Logo } from './components/ui'
import { LanguageProvider } from './i18n/LanguageProvider'
import { LANGS, useI18n, type Lang } from './i18n/messages'
import { Audit } from './pages/Audit'
import { IncidentDetail } from './pages/IncidentDetail'
import { IncidentList } from './pages/IncidentList'
import { Login } from './pages/Login'
import { Servers } from './pages/Servers'
import { Settings } from './pages/Settings'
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

function LanguageSwitch() {
  const { lang, setLang, t } = useI18n()
  return (
    <label className="lang">
      <span className="sr-only">{t('lang.label')}</span>
      <select value={lang} onChange={(e) => { setLang(e.target.value as Lang) }}>
        {LANGS.map((l) => <option key={l.value} value={l.value}>{l.value.toUpperCase()}</option>)}
      </select>
    </label>
  )
}

function Shell() {
  const { session, loading, logout } = useSession()
  const { t } = useI18n()
  const { pathname } = useLocation()
  const onIncidents = pathname === '/' || pathname.startsWith('/incidents')
  if (loading) return <Loading what="Bastion" />
  if (!session) return <Login />
  const admin = session.user.role === 'admin'
  return (
    <>
      <header className="topbar">
        <div className="topbar-inner">
          <Link to="/" className="brand">
            <Logo /> <span>Bastion</span>
          </Link>
          <nav className="mainnav" aria-label={t('nav.main')}>
            <NavLink to="/" className={() => (onIncidents ? 'active' : '')}>
              {t('nav.incidents')}
            </NavLink>
            <NavLink to="/servers">{t('nav.servers')}</NavLink>
            <NavLink to="/settings">{t('nav.settings')}</NavLink>
            {admin && <NavLink to="/audit">{t('nav.audit')}</NavLink>}
          </nav>
          <TenantTag />
          <div className="who">
            <span className="who-id">
              {session.user.email} · {session.user.role}
            </span>
            <LanguageSwitch />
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
          <Route path="/servers" element={<Servers />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/audit" element={<Audit />} />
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
      <LanguageProvider>
        <BrowserRouter>
          <SessionProvider>
            <Shell />
          </SessionProvider>
        </BrowserRouter>
      </LanguageProvider>
    </QueryClientProvider>
  )
}
