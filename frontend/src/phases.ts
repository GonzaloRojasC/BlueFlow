import type { TranslationKey } from './i18n/translations'

/** Incident-response phases 01–08 (monograph Fig. 2), fixed by the hybrid orchestrator. */
export const PHASES = [
  { id: 'sources', number: 1 },
  { id: 'detection', number: 2 },
  { id: 'triage', number: 3 },
  { id: 'policy', number: 4 },
  { id: 'approval', number: 5 },
  { id: 'containment', number: 6 },
  { id: 'evidence', number: 7 },
  { id: 'lessons', number: 8 },
] as const

export type PhaseId = (typeof PHASES)[number]['id']

/** "03 Triage" in English, "03 Triaje" in Spanish: the two-digit number plus the translated name. */
export function phaseLabel(id: PhaseId, number: number, t: (key: TranslationKey, vars?: Record<string, string | number>) => string): string {
  return `${String(number).padStart(2, '0')} ${t(`phase.${id}` as TranslationKey)}`
}
