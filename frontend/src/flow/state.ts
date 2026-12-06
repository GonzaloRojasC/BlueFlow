/** Pure reducer: backend events → what the UI shows (phase, agents, tools, approvals, log). */
import type { PhaseId } from '../phases'
import { type ActivityItem, MAX_ACTIVITY_TEXT, appendActivity, cap, compactJson } from './activity'
import type { BlueFlowEvent } from './events'

export const MAX_LOG = 300
export const AGENTS = ['detection', 'triage', 'response'] as const
export type AgentName = (typeof AGENTS)[number]

export type RunStatus = 'running' | 'ok' | 'failed' | 'idle'

export interface AgentState {
  status: RunStatus
  runs: number
  turns: number
  costUsd: number
  lastError: string | null
}

export interface ToolState {
  key: string
  tool: string
  server: string | null
  name: string
  agent: string
  calls: number
  errors: number
  active: boolean
}

export interface ProposedAction {
  action: string
  target: string
  ttl_minutes: number
  justification: string
}

export interface PendingApproval {
  requestId: string
  incident: string
  action: ProposedAction
  reasons: string[]
  at: string
}

export interface RunState {
  id: string | null
  status: 'running' | 'finished' | 'failed'
  costUsd: number
  incidents: number
  error: string | null
  /** Model the run's agents used, when the server said so. */
  model: string | null
}

/** Approval request a chat question was about (no request id: the model never sees it). */
export interface ChatApproval {
  action: string
  target: string
  ttl_minutes: number
  incident: string
}

export interface ChatMessage {
  /** chat_id plus role, unique per message. */
  id: string
  role: 'user' | 'assistant'
  /** Model-written (assistant) or user/attacker-influenced text: only ever shown as safe markdown/plain text. */
  text: string
  model: string | null
  approval: ChatApproval | null
  error: string | null
  costUsd: number
}

export interface ChatState {
  messages: ChatMessage[]
  /** chat_id of the question still waiting for its answer. */
  pendingId: string | null
}

export const MAX_CHAT_MESSAGES = 50

export interface FlowState {
  lastSeq: number
  activePhase: PhaseId | null
  activeAgent: string | null
  agents: Record<string, AgentState>
  tools: Record<string, ToolState>
  /** tool_use_id → tool key, until the result arrives. */
  openCalls: Record<string, string>
  approvals: PendingApproval[]
  run: RunState | null
  /** Node/edge id → number of events that touched it; animations replay on change. */
  pulses: Record<string, number>
  log: BlueFlowEvent[]
  chat: ChatState
  /** Per agent: its latest sequence of messages, tool calls and results. */
  activity: Record<string, ActivityItem[]>
}

const idleAgent = (): AgentState => ({ status: 'idle', runs: 0, turns: 0, costUsd: 0, lastError: null })

export const initialState: FlowState = {
  lastSeq: 0,
  activePhase: null,
  activeAgent: null,
  agents: Object.fromEntries(AGENTS.map((a) => [a, idleAgent()])),
  tools: {},
  openCalls: {},
  approvals: [],
  run: null,
  pulses: {},
  log: [],
  chat: { messages: [], pendingId: null },
  activity: {},
}

/** Internal SDK tool that only submits the structured answer; not a security tool. */
const HIDDEN_TOOLS = new Set(['StructuredOutput'])

const PHASE_IDS: readonly PhaseId[] = ['sources', 'detection', 'triage', 'policy', 'approval', 'containment', 'evidence', 'lessons']

const str = (value: unknown): string | null => (typeof value === 'string' ? value : null)
const num = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) ? value : 0)

/** "03_triage" → "triage"; "closed" or anything unknown → null. */
export function phaseOf(value: unknown): PhaseId | null {
  const text = str(value)
  if (!text) return null
  const id = text.slice(text.indexOf('_') + 1) as PhaseId
  return PHASE_IDS.includes(id) ? id : null
}

function bump(pulses: Record<string, number>, ...ids: string[]): Record<string, number> {
  const next = { ...pulses }
  for (const id of ids) next[id] = (next[id] ?? 0) + 1
  return next
}

function agentState(state: FlowState, agent: string): AgentState {
  return state.agents[agent] ?? idleAgent()
}

function asAction(value: unknown): ProposedAction | null {
  if (typeof value !== 'object' || value === null) return null
  const v = value as Record<string, unknown>
  const action = str(v.action)
  const target = str(v.target)
  if (!action || !target) return null
  return { action, target, ttl_minutes: num(v.ttl_minutes), justification: str(v.justification) ?? '' }
}

function apply(state: FlowState, event: BlueFlowEvent): FlowState {
  const d = event.data
  switch (event.kind) {
    case 'run_started':
      return {
        ...state,
        run: { id: event.run_id, status: 'running', costUsd: 0, incidents: 0, error: null, model: str(d.model) },
        activePhase: null,
        activeAgent: null,
        agents: Object.fromEntries(Object.entries(state.agents).map(([k, a]) => [k, { ...a, status: 'idle' as const }])),
        pulses: bump(state.pulses, 'orchestrator'),
      }
    case 'run_finished':
      return {
        ...state,
        activeAgent: null,
        run: {
          id: event.run_id,
          status: str(d.error) ? 'failed' : 'finished',
          costUsd: num(d.total_cost_usd),
          incidents: num(d.incidents),
          error: str(d.error),
          model: state.run?.model ?? null,
        },
      }
    case 'run_failed':
      return {
        ...state,
        activeAgent: null,
        run: {
          id: state.run?.id ?? event.run_id,
          status: 'failed',
          costUsd: state.run?.costUsd ?? 0,
          incidents: 0,
          error: str(d.error),
          model: state.run?.model ?? null,
        },
      }
    case 'transition': {
      const from = phaseOf(d.from)
      const to = phaseOf(d.to)
      const ids = from && to ? [`edge:${from}->${to}`] : []
      if (to && to !== 'sources') ids.push(to === 'detection' || to === 'triage' ? `agent:${to}` : `gate:${to}`)
      return { ...state, activePhase: to, pulses: bump(state.pulses, ...ids) }
    }
    case 'phase_started': {
      const agent = str(d.agent)
      if (!agent) return state
      const prev = agentState(state, agent)
      return {
        ...state,
        activeAgent: agent,
        agents: { ...state.agents, [agent]: { ...prev, status: 'running' } },
        pulses: bump(state.pulses, `agent:${agent}`, `edge:orchestrator->${agent}`),
      }
    }
    case 'phase_finished': {
      const agent = str(d.agent)
      if (!agent) return state
      const prev = agentState(state, agent)
      const ok = d.ok === true
      return {
        ...state,
        activeAgent: state.activeAgent === agent ? null : state.activeAgent,
        agents: {
          ...state.agents,
          [agent]: {
            status: ok ? 'ok' : 'failed',
            runs: prev.runs + 1,
            turns: prev.turns + num(d.turns),
            costUsd: prev.costUsd + num(d.cost_usd),
            lastError: ok ? null : str(d.error),
          },
        },
      }
    }
    case 'tool_call': {
      const tool = str(d.tool)
      const agent = str(d.agent)
      const useId = str(d.tool_use_id)
      if (!tool || !agent || HIDDEN_TOOLS.has(tool)) return state
      const key = `tool:${tool}`
      const prev = state.tools[key]
      return {
        ...state,
        tools: {
          ...state.tools,
          [key]: {
            key,
            tool,
            server: str(d.server),
            name: str(d.name) ?? tool,
            agent,
            calls: (prev?.calls ?? 0) + 1,
            errors: prev?.errors ?? 0,
            active: true,
          },
        },
        openCalls: useId ? { ...state.openCalls, [useId]: key } : state.openCalls,
        pulses: bump(state.pulses, key, `edge:${agent}->${key}`),
      }
    }
    case 'tool_result': {
      const useId = str(d.tool_use_id)
      const key = useId ? state.openCalls[useId] : undefined
      if (!useId || !key || !state.tools[key]) return state
      const { [useId]: _closed, ...openCalls } = state.openCalls
      const still = Object.values(openCalls).includes(key)
      const prev = state.tools[key]
      return {
        ...state,
        openCalls,
        tools: { ...state.tools, [key]: { ...prev, active: still, errors: prev.errors + (d.is_error === true ? 1 : 0) } },
      }
    }
    case 'approval_requested': {
      const requestId = str(d.request_id)
      const action = asAction(d.action)
      if (!requestId || !action || state.approvals.some((a) => a.requestId === requestId)) return state
      const reasons = Array.isArray(d.reasons) ? d.reasons.filter((r): r is string => typeof r === 'string') : []
      return {
        ...state,
        approvals: [...state.approvals, { requestId, incident: str(d.incident) ?? '', action, reasons, at: event.at }],
        pulses: bump(state.pulses, 'gate:approval'),
      }
    }
    case 'approval_closed': {
      const requestId = str(d.request_id)
      return { ...state, approvals: state.approvals.filter((a) => a.requestId !== requestId) }
    }
    case 'action_outcome':
      return d.executed === true ? { ...state, pulses: bump(state.pulses, 'gate:containment') } : state
    default:
      return state
  }
}

function asChatApproval(value: unknown): ChatApproval | null {
  if (typeof value !== 'object' || value === null) return null
  const v = value as Record<string, unknown>
  const action = str(v.action)
  const target = str(v.target)
  if (!action || !target) return null
  return { action, target, ttl_minutes: num(v.ttl_minutes), incident: str(v.incident) ?? '' }
}

const CHAT_KINDS = new Set(['chat_question', 'chat_answer'])

/** The conversation lives in its own slice: chat events never reach the event log. */
function applyChat(state: FlowState, event: BlueFlowEvent): FlowState {
  const d = event.data
  const chatId = str(d.chat_id)
  if (!chatId) return state
  const keep = (messages: ChatMessage[]) => messages.slice(-MAX_CHAT_MESSAGES)
  if (event.kind === 'chat_question') {
    const text = str(d.message)
    if (text === null) return state
    const message: ChatMessage = {
      id: `${chatId}:user`,
      role: 'user',
      text,
      model: str(d.model),
      approval: asChatApproval(d.approval),
      error: null,
      costUsd: 0,
    }
    return { ...state, chat: { messages: keep([...state.chat.messages, message]), pendingId: chatId } }
  }
  const text = str(d.text)
  if (text === null || state.chat.pendingId !== chatId) return state
  const message: ChatMessage = {
    id: `${chatId}:assistant`,
    role: 'assistant',
    text,
    model: str(d.model),
    approval: null,
    error: str(d.error),
    costUsd: num(d.cost_usd),
  }
  return { ...state, chat: { messages: keep([...state.chat.messages, message]), pendingId: null } }
}

/** Keeps what each agent said and called, in order; a new run of the agent starts a new sequence. */
function trackActivity(state: FlowState, event: BlueFlowEvent): FlowState {
  const d = event.data
  const agent = str(d.agent)
  if (!agent) return state
  const item = (kind: ActivityItem['kind'], text: string, detail: string | null = null, isError = false): FlowState => ({
    ...state,
    activity: appendActivity(state.activity, agent, { id: event.seq, kind, text: cap(text, MAX_ACTIVITY_TEXT), detail, isError }),
  })
  switch (event.kind) {
    case 'phase_started':
      return { ...state, activity: { ...state.activity, [agent]: [] } }
    case 'agent_text': {
      const text = str(d.text)
      return text === null ? state : item('text', text)
    }
    case 'tool_call': {
      const name = str(d.name) ?? str(d.tool)
      const tool = str(d.tool)
      if (!name || !tool || HIDDEN_TOOLS.has(tool)) return state
      return item('tool', name, compactJson(d.input))
    }
    case 'tool_result': {
      const content = str(d.content)
      return content === null ? state : item('result', content, null, d.is_error === true)
    }
    default:
      return state
  }
}

export function reduce(state: FlowState, event: BlueFlowEvent): FlowState {
  if (event.seq <= state.lastSeq) return state
  if (CHAT_KINDS.has(event.kind)) return { ...applyChat(state, event), lastSeq: event.seq }
  const next = trackActivity(apply(state, event), event)
  const log = [...next.log, event]
  return { ...next, lastSeq: event.seq, log: log.length > MAX_LOG ? log.slice(log.length - MAX_LOG) : log }
}

export function reduceAll(state: FlowState, events: readonly BlueFlowEvent[]): FlowState {
  return events.reduce(reduce, state)
}

export type StreamAction = { type: 'snapshot' | 'events'; events: readonly BlueFlowEvent[] }

/**
 * A snapshot is the server's whole recent history (sent on every connect), so it
 * replaces the state: after a service restart its sequence numbers start at 1 again.
 */
export function streamReducer(state: FlowState, action: StreamAction): FlowState {
  return action.type === 'snapshot' ? reduceAll(initialState, action.events) : reduceAll(state, action.events)
}
