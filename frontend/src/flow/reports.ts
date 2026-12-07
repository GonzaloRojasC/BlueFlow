/** What the UI knows about the report being read, and names for the report files. */
import type { Lang, TranslationKey } from '../i18n/translations'
import { translate } from '../i18n/useI18n'
import type { ReportDoc, ReportEntry, ReportKind, ServerMessage } from './events'

export type ReportView =
  | { path: string; status: 'loading' }
  | { path: string; status: 'ready'; doc: ReportDoc }
  | { path: string; status: 'error'; error: string }

const KIND_TITLE_KEYS: Record<ReportKind, TranslationKey> = {
  evidence: 'reports.titleEvidence',
  notification: 'reports.titleNotification',
  lessons: 'reports.titleLessons',
  eval: 'reports.titleEval',
}

export function kindOfPath(path: string): ReportKind {
  if (path.startsWith('eval/')) return 'eval'
  if (path.endsWith('notification.md')) return 'notification'
  if (path.endsWith('lessons.json')) return 'lessons'
  return 'evidence'
}

/** Defaults to English so every existing caller keeps today's exact title. */
export const reportTitle = (path: string, lang: Lang = 'en'): string => translate(lang, KIND_TITLE_KEYS[kindOfPath(path)])

/** A short line under the title: the incident and run for evidence files, the file name for evaluations. */
export function reportSubtitle(entry: Pick<ReportEntry, 'path' | 'run' | 'incident'>): string {
  if (entry.incident && entry.run) return `incident ${entry.incident} · run ${entry.run}`
  return entry.path.slice(entry.path.lastIndexOf('/') + 1)
}

export const isMarkdownPath = (path: string): boolean => path.endsWith('.md')

/** The answer to a read request updates the open report only when it is the one still open. */
export function reportViewAfter(view: ReportView | null, message: ServerMessage): ReportView | null {
  if (!view) return view
  if (message.type === 'report' && message.doc.path === view.path) return { path: view.path, status: 'ready', doc: message.doc }
  if (message.type === 'report_error' && message.path === view.path) return { path: view.path, status: 'error', error: message.error }
  return view
}

/** JSON reports are shown indented; anything that does not parse is shown as it is. */
export function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
}
