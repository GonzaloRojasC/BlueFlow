/**
 * What an agent actually did, as the SDK reported it (`agent_text`, `tool_call`, `tool_result`).
 * Nothing here is invented: no extended thinking is requested, so the "thought" of an agent is
 * its latest message or tool call. The text is model-written or tool-derived, so it is only ever
 * shown as plain text or safe markdown.
 */
import type { Lang } from '../i18n/translations'
import type { FlowState } from './state'

export const MAX_ACTIVITY = 60
export const MAX_ACTIVITY_TEXT = 4000
const MAX_ACTIVITY_DETAIL = 1000
/** Characters of the first line shown in the bubble before the "...". */
export const THOUGHT_CHARS = 90

const AGENT_LABELS_EN: Record<string, string> = {
  detection: 'Detection agent',
  triage: 'Triage agent',
  response: 'Response agent',
}

const AGENT_LABELS_ES: Record<string, string> = {
  detection: 'Agente de detección',
  triage: 'Agente de triaje',
  response: 'Agente de respuesta',
}

/** Defaults to English so every existing caller keeps today's exact label. */
export function agentLabel(agent: string, lang: Lang = 'en'): string | undefined {
  return (lang === 'es' ? AGENT_LABELS_ES : AGENT_LABELS_EN)[agent]
}

export interface ActivityItem {
  /** Sequence number of the event it came from. */
  id: number
  kind: 'text' | 'tool' | 'result'
  /** Message text, tool name or tool output. */
  text: string
  /** Tool input as compact JSON (tool calls only). */
  detail: string | null
  isError: boolean
}

export function cap(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text
}

export function compactJson(value: unknown): string | null {
  try {
    const text = JSON.stringify(value)
    return text === undefined ? null : cap(text, MAX_ACTIVITY_DETAIL)
  } catch {
    return null
  }
}

export function appendActivity(
  activity: Record<string, ActivityItem[]>,
  agent: string,
  item: ActivityItem,
): Record<string, ActivityItem[]> {
  const next = [...(activity[agent] ?? []), item]
  return { ...activity, [agent]: next.length > MAX_ACTIVITY ? next.slice(next.length - MAX_ACTIVITY) : next }
}

/** One line for the bubble: the latest message (first line) or tool call of a running agent, cut with "...".
 * Defaults to English so every existing caller keeps today's exact text. */
export function thoughtOf(state: FlowState, agent: string, lang: Lang = 'en'): string | null {
  if (state.agents[agent]?.status !== 'running') return null
  const items = state.activity[agent] ?? []
  const calling = lang === 'es' ? 'Llamando a' : 'Calling'
  for (let i = items.length - 1; i >= 0; i--) {
    const item = items[i]
    if (item.kind === 'tool') return `${calling} ${cap(item.text, THOUGHT_CHARS)}...`
    if (item.kind === 'text') {
      const line = item.text.split('\n').find((l) => l.trim() !== '')?.trim()
      if (!line) continue
      return line.length > THOUGHT_CHARS ? `${line.slice(0, THOUGHT_CHARS).trimEnd()}...` : `${line}...`
    }
  }
  return null
}
