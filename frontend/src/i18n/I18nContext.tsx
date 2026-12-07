import { type ReactNode, useEffect, useMemo, useState } from 'react'
import { I18nContext, type I18nValue, translate } from './useI18n'
import type { Lang } from './translations'

const STORAGE_KEY = 'blueflow:lang'

function storedLang(): Lang {
  try {
    const value = localStorage.getItem(STORAGE_KEY)
    if (value === 'en' || value === 'es') return value
  } catch {
    // localStorage unavailable (private mode, disabled storage): fall back to the default below.
  }
  return 'en'
}

/** Language state for the whole app: English by default, persisted in localStorage once chosen. */
export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLang] = useState<Lang>(storedLang)

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, lang)
    } catch {
      // Nothing to persist to; the toggle still works for the rest of the session.
    }
  }, [lang])

  const value = useMemo<I18nValue>(() => ({ lang, setLang, t: (key, vars) => translate(lang, key, vars) }), [lang])

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}
