/**
 * Pure graph builder: FlowState → React Flow nodes and edges.
 *
 * Layout: the orchestrator on top; the phase pipeline in one row (agents for
 * detection and triage, code gates for policy → lessons); the response agent
 * under the policy gate it plans for; each MCP tool appears under the agent
 * that called it. Positions are fixed here; GSAP never moves nodes.
 */
import type { Edge, Node } from '@xyflow/react'
import type { PhaseId } from '../phases'
import { thoughtOf } from './activity'
import type { FlowState, RunStatus } from './state'

export type FlowNodeKind = 'orchestrator' | 'agent' | 'gate' | 'tool'

interface NodeInfo {
  kind: FlowNodeKind
  label: string
  detail: string
  status: RunStatus
  current: boolean
  /** Agent nodes only: which agent this is and, while it runs, its latest line (see `thoughtOf`). */
  agent?: string
  thought?: string | null
}

export type FlowNodeData = NodeInfo & { pulse: number } & Record<string, unknown>

export interface FlowEdgeData extends Record<string, unknown> {
  pulse: number
}

export type FlowNode = Node<FlowNodeData, 'flow'>
export type FlowEdge = Edge<FlowEdgeData, 'packet'>

const COLUMN = 170
const PIPELINE_Y = 170
const BELOW_Y = 340
/** Each node shows its label under the orb, so stacked tools need room for it. */
const TOOL_STEP = 112

/** Pipeline stages after 01 sources (code reads the sources). */
const STAGES: { phase: PhaseId; id: string; kind: FlowNodeKind; label: string; detail: string }[] = [
  { phase: 'detection', id: 'agent:detection', kind: 'agent', label: 'Detection agent', detail: '02 · groups alerts' },
  { phase: 'triage', id: 'agent:triage', kind: 'agent', label: 'Triage agent', detail: '03 · verdict + exposure' },
  { phase: 'policy', id: 'gate:policy', kind: 'gate', label: 'Policy', detail: '04 · deterministic' },
  { phase: 'approval', id: 'gate:approval', kind: 'gate', label: 'Human approval', detail: '05 · high impact' },
  { phase: 'containment', id: 'gate:containment', kind: 'gate', label: 'Containment', detail: '06 · with expiry' },
  { phase: 'evidence', id: 'gate:evidence', kind: 'gate', label: 'Evidence', detail: '07 · record' },
  { phase: 'lessons', id: 'gate:lessons', kind: 'gate', label: 'Lessons', detail: '08 · close' },
]

function agentStatus(state: FlowState, agent: string): RunStatus {
  return state.agents[agent]?.status ?? 'idle'
}

function node(id: string, x: number, y: number, data: NodeInfo, state: FlowState): FlowNode {
  return { id, type: 'flow', position: { x, y }, data: { ...data, pulse: state.pulses[id] ?? 0 }, draggable: false }
}

/** Handle pairs: along the pipeline, down from a parent, or up into the gate above. */
type Direction = 'right' | 'down' | 'up'
const HANDLES: Record<Direction, [string, string]> = {
  right: ['out-right', 'in-left'],
  down: ['out-bottom', 'in-top'],
  up: ['out-top', 'in-bottom'],
}

function edge(id: string, source: string, target: string, animated: boolean, state: FlowState, direction: Direction): FlowEdge {
  const [sourceHandle, targetHandle] = HANDLES[direction]
  return { id, source, target, sourceHandle, targetHandle, type: 'packet', animated, data: { pulse: state.pulses[id] ?? 0 } }
}

export function buildGraph(state: FlowState): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const nodes: FlowNode[] = []
  const edges: FlowEdge[] = []
  const columnOf: Record<string, number> = {}

  const run = state.run
  nodes.push(
    node(
      'orchestrator',
      3 * COLUMN,
      0,
      {
        kind: 'orchestrator',
        label: 'Orchestrator',
        detail: run ? `run ${run.status}` : 'waiting for a run',
        status: run?.status === 'running' ? 'running' : run?.status === 'failed' ? 'failed' : run ? 'ok' : 'idle',
        current: run?.status === 'running',
      },
      state,
    ),
  )

  STAGES.forEach((stage, index) => {
    const agent = stage.kind === 'agent' ? stage.phase : null
    columnOf[stage.phase] = index
    nodes.push(
      node(
        stage.id,
        index * COLUMN,
        PIPELINE_Y,
        {
          kind: stage.kind,
          label: stage.label,
          detail: stage.detail,
          status: agent ? agentStatus(state, agent) : state.activePhase === stage.phase ? 'running' : 'idle',
          current: state.activePhase === stage.phase,
          ...(agent ? { agent, thought: thoughtOf(state, agent) } : {}),
        },
        state,
      ),
    )
    if (index > 0) {
      const prev = STAGES[index - 1]
      const id = `edge:${prev.phase}->${stage.phase}`
      edges.push(edge(id, prev.id, stage.id, state.activePhase === stage.phase, state, 'right'))
    }
  })
  // Not-a-true-positive and failures jump from triage straight to evidence.
  edges.push(edge('edge:triage->evidence', 'agent:triage', 'gate:evidence', false, state, 'right'))

  columnOf.response = columnOf.policy
  nodes.push(
    node(
      'agent:response',
      columnOf.policy * COLUMN,
      BELOW_Y,
      {
        kind: 'agent',
        label: 'Response agent',
        detail: 'proposes actions only',
        status: agentStatus(state, 'response'),
        current: state.activeAgent === 'response',
        agent: 'response',
        thought: thoughtOf(state, 'response'),
      },
      state,
    ),
  )
  edges.push(edge('edge:response->policy', 'agent:response', 'gate:policy', state.activeAgent === 'response', state, 'up'))

  for (const agent of ['detection', 'triage', 'response']) {
    const id = `edge:orchestrator->${agent}`
    edges.push(edge(id, 'orchestrator', `agent:${agent}`, state.activeAgent === agent, state, 'down'))
  }

  // Tools stack under the agent that called them (the response agent already sits one row lower).
  const stacked: Record<string, number> = {}
  for (const tool of Object.values(state.tools)) {
    const column = columnOf[tool.agent] ?? 0
    const top = tool.agent === 'response' ? BELOW_Y + TOOL_STEP + 30 : BELOW_Y
    const slot = stacked[tool.agent] ?? 0
    stacked[tool.agent] = slot + 1
    nodes.push(
      node(
        tool.key,
        column * COLUMN,
        top + slot * TOOL_STEP,
        {
          kind: 'tool',
          label: tool.name,
          detail: tool.server ?? 'built-in',
          status: tool.active ? 'running' : tool.errors > 0 ? 'failed' : 'ok',
          current: tool.active,
        },
        state,
      ),
    )
    edges.push(edge(`edge:${tool.agent}->${tool.key}`, `agent:${tool.agent}`, tool.key, tool.active, state, 'down'))
  }

  return { nodes, edges }
}
