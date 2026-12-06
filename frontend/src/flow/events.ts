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

export type ServerMessage =
  | { type: 'snapshot'; events: BlueFlowEvent[] }
  | { type: 'event'; event: BlueFlowEvent }
  | { type: 'ack'; run?: string; request_id?: string }
  | { type: 'error'; error: string }

export type ClientMessage =
  | { type: 'run'; since_minutes: number; model?: string }
  | { type: 'approval'; request_id: string; approved: boolean }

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
    default:
      return null
  }
}
