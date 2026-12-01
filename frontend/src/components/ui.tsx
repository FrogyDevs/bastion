import type { ReactNode } from 'react'

import { ApiError } from '../api/client'
import { label } from '../format'

/** The product mark: a shield with a tower inside. */
export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <path
        d="M16 4 6 7.8v7.5c0 6.2 4.2 11.5 10 12.9 5.8-1.4 10-6.7 10-12.9V7.8L16 4Z"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path d="M11.5 10.5h3.2v3h2.6v-3h3.2v7.2c0 2.2-1.8 3.9-4.5 4.8-2.7-.9-4.5-2.6-4.5-4.8v-7.2Z" fill="currentColor" />
    </svg>
  )
}

export function Badge({ kind, value }: { kind: 'sev' | 'status' | 'risk'; value: string }) {
  return (
    <span className={`badge badge-${kind} ${kind}-${value}`}>
      {kind === 'status' && <span className="dot" aria-hidden="true" />}
      {label(value)}
    </span>
  )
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

/** A titled panel: the one container used on every page. */
export function Panel({ id, title, actions, children }: {
  id: string
  title: string
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <section className="panel" aria-labelledby={id}>
      <header className="panel-head">
        <h2 id={id}>{title}</h2>
        {actions}
      </header>
      <div className="panel-body">{children}</div>
    </section>
  )
}
