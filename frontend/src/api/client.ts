// Thin fetch wrapper. The session lives in an HttpOnly cookie the page never sees;
// the CSRF token is kept in memory only (never storage, never shown) and sent on writes.

import type { ApiErrorBody } from './types'

export const API_BASE = '/api'

let csrfToken: string | null = null
let onUnauthenticated: (() => void) | null = null

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

const MESSAGES: Record<number, string> = {
  401: 'Your session has ended. Please log in again.',
  403: 'You are not allowed to do this.',
  404: 'Not found. It may belong to another tenant or no longer exist.',
  429: 'Too many requests. Wait a minute and try again.',
}

async function toError(res: Response): Promise<ApiError> {
  let code = 'error'
  let message = MESSAGES[res.status] ?? `The server answered ${String(res.status)}.`
  try {
    const body = (await res.json()) as Partial<ApiErrorBody>
    if (body.error) {
      code = body.error.code
      message = body.error.message || message
    }
  } catch {
    // not JSON (proxy error page): keep the generic message
  }
  return new ApiError(res.status, code, message)
}

type Query = Record<string, string | number | boolean | string[] | undefined | null>

export function buildUrl(path: string, query?: Query): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value === undefined || value === null || value === '') continue
    if (Array.isArray(value)) value.forEach((v) => { params.append(key, v) })
    else params.append(key, String(value))
  }
  const qs = params.toString()
  return `${API_BASE}${path}${qs ? `?${qs}` : ''}`
}

export async function api<T>(
  path: string,
  options: { method?: string; body?: unknown; query?: Query } = {},
): Promise<T> {
  const method = options.method ?? 'GET'
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken
  const res = await fetch(buildUrl(path, options.query), {
    method,
    headers,
    credentials: 'same-origin',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })
  if (!res.ok) {
    const err = await toError(res)
    // /auth/* answers 401 as part of normal flow (no session yet, wrong password).
    if (res.status === 401 && !path.startsWith('/auth/')) onUnauthenticated?.()
    throw err
  }
  return (await res.json()) as T
}
