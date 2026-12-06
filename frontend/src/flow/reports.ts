/** What the UI knows about the report being read, and names for the report files. */
import type { ReportDoc, ReportEntry, ReportKind, ServerMessage } from './events'

export type ReportView =
  | { path: string; status: 'loading' }
  | { path: string; status: 'ready'; doc: ReportDoc }
  | { path: string; status: 'error'; error: string }

export const KIND_LABELS: Record<ReportKind, string> = {
  evidence: 'Evidence record',
  notification: 'Notification draft',
  lessons: 'Lessons learned',
  eval: 'Evaluation report',
}

export function kindOfPath(path: string): ReportKind {
  if (path.startsWith('eval/')) return 'eval'
  if (path.endsWith('notification.md')) return 'notification'
  if (path.endsWith('lessons.json')) return 'lessons'
  return 'evidence'
}

export const reportTitle = (path: string): string => KIND_LABELS[kindOfPath(path)]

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
