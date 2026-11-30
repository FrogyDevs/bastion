import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from 'react'

import { api, ApiError, setCsrfToken, setUnauthenticatedHandler } from '../api/client'
import type { Session } from '../api/types'

interface SessionState {
  session: Session | null
  loading: boolean
  login: (input: LoginInput) => Promise<void>
  logout: () => Promise<void>
}

export interface LoginInput {
  tenant: string
  email: string
  password: string
  totp: string
}

const SessionContext = createContext<SessionState | null>(null)
const ME = ['auth', 'me'] as const

async function fetchMe(): Promise<Session | null> {
  try {
    return await api<Session>('/auth/me')
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) return null
    throw err
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient()
  const me = useQuery({ queryKey: ME, queryFn: fetchMe, staleTime: Infinity, retry: false })
  const session = me.data ?? null

  useEffect(() => {
    setCsrfToken(session?.csrf_token ?? null)
  }, [session])

  const signedOut = useCallback(() => {
    setCsrfToken(null)
    client.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' })
    client.setQueryData(ME, null)
  }, [client])

  useEffect(() => {
    setUnauthenticatedHandler(signedOut)
    return () => { setUnauthenticatedHandler(null) }
  }, [signedOut])

  const login = useCallback(
    async (input: LoginInput) => {
      const next = await api<Session>('/auth/login', { method: 'POST', body: input })
      setCsrfToken(next.csrf_token)
      client.setQueryData(ME, next)
    },
    [client],
  )

  const logout = useCallback(async () => {
    try {
      await api('/auth/logout', { method: 'POST' })
    } finally {
      signedOut()
    }
  }, [signedOut])

  const value = useMemo(
    () => ({ session, loading: me.isPending, login, logout }),
    [session, me.isPending, login, logout],
  )
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useSession(): SessionState {
  const ctx = useContext(SessionContext)
  if (!ctx) throw new Error('useSession outside SessionProvider')
  return ctx
}
