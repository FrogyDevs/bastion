import type { Proposal } from './api/types'

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const timeOnly = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' })

export function formatTime(iso: string | null | undefined, short = false): string {
  if (!iso) return '–'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '–' : (short ? timeOnly : dateTime).format(d)
}

export function label(value: string): string {
  const text = value.replace(/_/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

/** The value the action targets (address, account, file), used for type-to-confirm. */
export function targetOf(p: Proposal): string {
  const { ip, user, path, fingerprint } = p.params
  return ip ?? user ?? path ?? fingerprint ?? Object.values(p.params)[0] ?? p.action
}

/** Save text as a file in the browser (no server round trip, nothing kept in storage). */
export function downloadText(name: string, text: string, type = 'text/plain'): void {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => { URL.revokeObjectURL(url) }, 1000)
}

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return 'never'
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000))
  if (s < 120) return `${String(s)} s ago`
  if (s < 7200) return `${String(Math.round(s / 60))} min ago`
  if (s < 172800) return `${String(Math.round(s / 3600))} h ago`
  return `${String(Math.round(s / 86400))} days ago`
}
