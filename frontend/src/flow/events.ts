/**
 * Messages from `blueflow serve` (backend/src/blueflow/service.py).
 *
 * Event payloads carry attacker-influenced text (alert fields, tool results).
 * They are validated for shape here and must only ever be rendered as plain
 * text (React escapes it); never as HTML.
 */

export interface BlueFlowEvent {
  seq: number
  at: string
  kind: string
  run_id: string | null
  incident_id: string | null
  phase: string | null
  data: Record<string, unknown>
}

export type ReportKind = 'evidence' | 'notification' | 'lessons' | 'eval'
const REPORT_KINDS: readonly string[] = ['evidence', 'notification', 'lessons', 'eval']

/** One listed report; `path` is the virtual path the server accepts back (never a disk path). */
export interface ReportEntry {
  path: string
  kind: ReportKind
  size: number
  modified: string
  run?: string
  incident?: string
}

export interface ReportDoc {
  path: string
  kind: ReportKind
  size: number
  truncated: boolean
  /** File text: model-written or log-derived, so only ever rendered as safe markdown or plain text. */
  content: string
}

export type ServerMessage =
  | { type: 'snapshot'; events: BlueFlowEvent[] }
  | { type: 'event'; event: BlueFlowEvent }
  | { type: 'ack'; run?: string; request_id?: string }
  | { type: 'error'; error: string }
  | { type: 'reports'; items: ReportEntry[] }
  | { type: 'report'; doc: ReportDoc }
  | { type: 'report_error'; path: string; error: string }

export type ClientMessage =
  | { type: 'run'; since_minutes: number; model?: string }
  | { type: 'approval'; request_id: string; approved: boolean }
  | { type: 'reports' }
  | { type: 'report'; path: string }
  | { type: 'chat'; message: string; model?: string; approval_request_id?: string }

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const optionalString = (value: unknown): value is string | null | undefined =>
  value === null || value === undefined || typeof value === 'string'

export function asEvent(value: unknown): BlueFlowEvent | null {
  if (!isRecord(value)) return null
  const { seq, at, kind, run_id, incident_id, phase, data } = value
  if (typeof seq !== 'number' || !Number.isInteger(seq) || typeof kind !== 'string' || !isRecord(data)) return null
  if (!optionalString(run_id) || !optionalString(incident_id) || !optionalString(phase)) return null
  return {
    seq,
    at: typeof at === 'string' ? at : '',
    kind,
    run_id: run_id ?? null,
    incident_id: incident_id ?? null,
    phase: phase ?? null,
    data,
  }
}

const isKind = (value: unknown): value is ReportKind => typeof value === 'string' && REPORT_KINDS.includes(value)

function asReportEntry(value: unknown): ReportEntry | null {
  if (!isRecord(value)) return null
  const { path, kind, size, modified, run, incident } = value
  if (typeof path !== 'string' || !isKind(kind) || typeof size !== 'number' || typeof modified !== 'string') return null
  const entry: ReportEntry = { path, kind, size, modified }
  if (typeof run === 'string') entry.run = run
  if (typeof incident === 'string') entry.incident = incident
  return entry
}

function asReportDoc(value: Record<string, unknown>): ReportDoc | null {
  const { path, kind, size, truncated, content } = value
  if (typeof path !== 'string' || !isKind(kind) || typeof size !== 'number') return null
  if (typeof truncated !== 'boolean' || typeof content !== 'string') return null
  return { path, kind, size, truncated, content }
}

export function parseServerMessage(raw: string): ServerMessage | null {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (!isRecord(value)) return null
  switch (value.type) {
    case 'snapshot': {
      if (!Array.isArray(value.events)) return null
      const events = value.events.map(asEvent).filter((e): e is BlueFlowEvent => e !== null)
      return { type: 'snapshot', events }
    }
    case 'event': {
      const event = asEvent(value.event)
      return event ? { type: 'event', event } : null
    }
    case 'ack': {
      const ack: ServerMessage = { type: 'ack' }
      if (typeof value.run === 'string') ack.run = value.run
      if (typeof value.request_id === 'string') ack.request_id = value.request_id
      return ack
    }
    case 'error':
      return typeof value.error === 'string' ? { type: 'error', error: value.error } : null
    case 'reports': {
      if (!Array.isArray(value.items)) return null
      return { type: 'reports', items: value.items.map(asReportEntry).filter((e): e is ReportEntry => e !== null) }
    }
    case 'report': {
      const doc = asReportDoc(value)
      return doc ? { type: 'report', doc } : null
    }
    case 'report_error':
      return typeof value.path === 'string' && typeof value.error === 'string'
        ? { type: 'report_error', path: value.path, error: value.error }
        : null
    default:
      return null
  }
}
