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
