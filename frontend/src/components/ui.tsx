import type { ReactNode } from 'react'

import { ApiError } from '../api/client'
import { label } from '../format'

export function Badge({ kind, value }: { kind: 'sev' | 'status' | 'risk'; value: string }) {
  return <span className={`badge ${kind}-${value}`}>{label(value)}</span>
}

export function Loading({ what }: { what: string }) {
  return (
    <p className="state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" /> Loading {what}…
    </p>
  )
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="state empty">{children}</p>
}

export function ErrorBox({ error, retry }: { error: unknown; retry?: () => void }) {
  const message =
    error instanceof ApiError ? error.message : 'Something went wrong. Check your connection.'
  return (
    <div className="error" role="alert">
      <span>{message}</span>
      {retry && (
        <button type="button" className="btn small" onClick={retry}>
          Try again
        </button>
      )}
    </div>
  )
}

export function Chips({ values, empty = '–' }: { values: string[] | undefined; empty?: string }) {
  if (!values?.length) return <span className="muted">{empty}</span>
  return (
    <ul className="chips">
      {values.map((v) => (
        <li key={v}>{v}</li>
      ))}
    </ul>
  )
}
