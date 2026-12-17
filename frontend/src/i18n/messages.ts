// Language scaffolding (WP-23): English now, German later. Strings that have a key
// here can be translated by filling in `de`; anything missing falls back to English.
// Log content is never translated or passed through here.

import { createContext, useContext } from 'react'

export type Lang = 'en' | 'de'
export const LANGS: { value: Lang; label: string }[] = [
  { value: 'en', label: 'English' },
  { value: 'de', label: 'Deutsch (preview)' },
]

export const en = {
  'nav.incidents': 'Incidents',
  'nav.servers': 'Servers',
  'nav.settings': 'Settings',
  'nav.audit': 'Audit log',
  'nav.main': 'Main',
  'lang.label': 'Language',
  'servers.title': 'Servers',
  'servers.sub': 'Linux servers that forward their logs to Bastion.',
  'settings.title': 'Settings',
  'settings.sub': 'Detection, response, retention and notifications for this organisation.',
  'audit.title': 'Audit log',
  'audit.sub': 'Every change, decision and action, in a tamper-evident chain.',
  'feedback.title': 'Your verdict',
}

export type MessageKey = keyof typeof en

// German: filled in later. Keys left out fall back to English.
const de: Partial<Record<MessageKey, string>> = {
  'nav.incidents': 'Vorfälle',
  'nav.servers': 'Server',
  'nav.settings': 'Einstellungen',
  'nav.audit': 'Protokoll',
  'lang.label': 'Sprache',
}

export const MESSAGES: Record<Lang, Partial<Record<MessageKey, string>>> = { en, de }

export interface I18n {
  lang: Lang
  setLang: (lang: Lang) => void
  t: (key: MessageKey) => string
}

export const I18nContext = createContext<I18n>({ lang: 'en', setLang: () => undefined, t: (k) => en[k] })

export function useI18n(): I18n {
  return useContext(I18nContext)
}
