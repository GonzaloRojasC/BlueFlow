import { useI18n } from './useI18n'

/** Two-language switch: shows the language it would switch to, labelled in the current one. */
export function LanguageToggle() {
  const { lang, setLang, t } = useI18n()
  const next = lang === 'en' ? 'es' : 'en'
  return (
    <button type="button" className="btn-ghost lang-toggle" aria-label={t('topbar.langToggleAria')} onClick={() => setLang(next)}>
      {next.toUpperCase()}
    </button>
  )
}
