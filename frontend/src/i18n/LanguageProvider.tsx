import { useCallback, useMemo, useState, type ReactNode } from 'react'

import { en, I18nContext, MESSAGES, type Lang, type MessageKey } from './messages'

const STORAGE_KEY = 'bastion.lang'

function initialLang(): Lang {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY)
    if (stored === 'en' || stored === 'de') return stored
  } catch {
    // storage blocked: use the default
  }
  return 'en'
}

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initialLang)
  const setLang = useCallback((next: Lang) => {
    setLangState(next)
    try {
      window.localStorage.setItem(STORAGE_KEY, next)
    } catch {
      // not remembered; still switches for this visit
    }
    document.documentElement.lang = next
  }, [])
  const t = useCallback((key: MessageKey) => MESSAGES[lang][key] ?? en[key], [lang])
  const value = useMemo(() => ({ lang, setLang, t }), [lang, setLang, t])
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}
