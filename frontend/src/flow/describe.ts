/** One plain-text line per event for the log. Text may be attacker-influenced: render as text only. */
import type { Lang } from '../i18n/translations'
import type { BlueFlowEvent } from './events'

const str = (value: unknown): string => (typeof value === 'string' ? value : value == null ? '' : String(value))

export function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}…` : text
}

function json(value: unknown, max: number): string {
  try {
    return clip(JSON.stringify(value) ?? '', max)
  } catch {
    return ''
  }
}

function action(value: unknown): string {
  if (typeof value !== 'object' || value === null) return ''
  const v = value as Record<string, unknown>
  return `${str(v.action)} ${str(v.target)}`.trim()
}

/** Defaults to English so every caller that does not pass a language keeps today's exact text. */
export function describe(event: BlueFlowEvent, lang: Lang = 'en'): string {
  const d = event.data
  if (lang === 'es') {
    switch (event.kind) {
      case 'service_started':
        return `Servicio iniciado (${str(d.reconciled_orphan_rules)} regla(s) huérfana(s) eliminada(s))`
      case 'run_started':
        return `Ejecución iniciada sobre los últimos ${str(d.since_minutes)} min`
      case 'run_finished':
        return d.error
          ? `La ejecución terminó con un error: ${clip(str(d.error), 200)}`
          : `Ejecución finalizada: ${str(d.incidents)} incidente(s), $${Number(d.total_cost_usd ?? 0).toFixed(3)}`
      case 'run_failed':
        return `La ejecución falló: ${clip(str(d.error), 200)}`
      case 'phase_started':
        return `El agente ${str(d.agent)} comenzó`
      case 'phase_finished':
        return d.ok === true
          ? `El agente ${str(d.agent)} terminó (${str(d.turns)} turnos)`
          : `El agente ${str(d.agent)} falló: ${clip(str(d.error), 200)}`
      case 'agent_text':
        return `${str(d.agent)}: ${clip(str(d.text), 240)}`
      case 'tool_call':
        return `${str(d.agent)} → ${str(d.name)} ${json(d.input, 120)}`
      case 'tool_result':
        return `${d.is_error === true ? 'error de herramienta' : 'resultado de herramienta'}: ${clip(str(d.content), 200)}`
      case 'incident_opened':
        return `Incidente abierto: ${clip(str(d.title), 160)}`
      case 'transition':
        return `${str(d.from)} → ${str(d.to)}: ${clip(str(d.reason), 200)}`
      case 'action_outcome':
        return `${action(d.action)}: ${str(d.final_verdict ?? d.verdict)}${d.executed === true ? ' (aplicada)' : ''}${d.error ? ` — ${clip(str(d.error), 120)}` : ''}`
      case 'approval_requested':
        return `Aprobación necesaria: ${action(d.action)}`
      case 'approval_closed':
        return d.approved === true ? 'Aprobación otorgada' : 'Aprobación denegada o vencida'
      case 'containment_reverted':
        return `Revertido ${str(d.action)} ${str(d.target)} (${str(d.status)})`
      case 'evidence_recorded':
        return `Evidencia registrada, sha256 ${str(d.sha256).slice(0, 16)}…; ${d.notification_due ? `notificación pendiente para ${str(d.notification_due)}` : 'no se necesita notificación'}`
      case 'lessons_recorded': {
        const items = Array.isArray(d.items) ? d.items : []
        return `${items.length} lección(es)${items.length ? `: ${clip(str(items[0]), 200)}` : ''}`
      }
      default:
        return event.kind
    }
  }
  switch (event.kind) {
    case 'service_started':
      return `Service started (${str(d.reconciled_orphan_rules)} orphan rule(s) removed)`
    case 'run_started':
      return `Run started over the last ${str(d.since_minutes)} min`
    case 'run_finished':
      return d.error ? `Run ended with an error: ${clip(str(d.error), 200)}` : `Run finished: ${str(d.incidents)} incident(s), $${Number(d.total_cost_usd ?? 0).toFixed(3)}`
    case 'run_failed':
      return `Run failed: ${clip(str(d.error), 200)}`
    case 'phase_started':
      return `${str(d.agent)} agent started`
    case 'phase_finished':
      return d.ok === true
        ? `${str(d.agent)} agent finished (${str(d.turns)} turns)`
        : `${str(d.agent)} agent failed: ${clip(str(d.error), 200)}`
    case 'agent_text':
      return `${str(d.agent)}: ${clip(str(d.text), 240)}`
    case 'tool_call':
      return `${str(d.agent)} → ${str(d.name)} ${json(d.input, 120)}`
    case 'tool_result':
      return `${d.is_error === true ? 'tool error' : 'tool result'}: ${clip(str(d.content), 200)}`
    case 'incident_opened':
      return `Incident opened: ${clip(str(d.title), 160)}`
    case 'transition':
      return `${str(d.from)} → ${str(d.to)}: ${clip(str(d.reason), 200)}`
    case 'action_outcome':
      return `${action(d.action)}: ${str(d.final_verdict ?? d.verdict)}${d.executed === true ? ' (applied)' : ''}${d.error ? ` — ${clip(str(d.error), 120)}` : ''}`
    case 'approval_requested':
      return `Approval needed: ${action(d.action)}`
    case 'approval_closed':
      return d.approved === true ? 'Approval granted' : 'Approval denied or expired'
    case 'containment_reverted':
      return `Reverted ${str(d.action)} ${str(d.target)} (${str(d.status)})`
    case 'evidence_recorded':
      return `Evidence recorded, sha256 ${str(d.sha256).slice(0, 16)}…; ${d.notification_due ? `notification due ${str(d.notification_due)}` : 'no notification needed'}`
    case 'lessons_recorded': {
      const items = Array.isArray(d.items) ? d.items : []
      return `${items.length} lesson(s)${items.length ? `: ${clip(str(items[0]), 200)}` : ''}`
    }
    default:
      return event.kind
  }
}
