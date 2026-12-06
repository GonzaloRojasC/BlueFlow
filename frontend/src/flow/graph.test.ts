import { describe, expect, it } from 'vitest'
import type { BlueFlowEvent } from './events'
import { buildGraph } from './graph'
import { initialState, reduceAll } from './state'

let seq = 0
function ev(kind: string, data: Record<string, unknown> = {}): BlueFlowEvent {
  seq += 1
  return { seq, at: '2026-12-06T12:00:00+00:00', kind, run_id: 'r1', incident_id: null, phase: null, data }
}

const call = (agent: string, id: string, server: string, name: string) =>
  ev('tool_call', { agent, tool_use_id: id, tool: `mcp__${server}__${name}`, server, name, input: {} })

describe('buildGraph', () => {
  it('starts with the orchestrator, the phase agents and the code gates', () => {
    const { nodes, edges } = buildGraph(initialState)
    const ids = nodes.map((n) => n.id)
    expect(ids).toEqual(
      expect.arrayContaining([
        'orchestrator',
        'agent:detection',
        'agent:triage',
        'agent:response',
        'gate:policy',
        'gate:approval',
        'gate:containment',
        'gate:evidence',
        'gate:lessons',
      ]),
    )
    expect(nodes.find((n) => n.id === 'gate:policy')?.data.kind).toBe('gate')
    expect(nodes.find((n) => n.id === 'agent:triage')?.data.kind).toBe('agent')
    // The pipeline is connected stage by stage.
    expect(edges.map((e) => e.id)).toEqual(
      expect.arrayContaining(['edge:detection->triage', 'edge:triage->policy', 'edge:policy->approval', 'edge:containment->evidence']),
    )
  })

  it('adds a tool node under the agent that called it', () => {
    const state = reduceAll(initialState, [call('detection', 'a', 'detection', 'list_alerts'), call('triage', 'b', 'exposure', 'asset_exposure')])
    const { nodes, edges } = buildGraph(state)
    const tool = nodes.find((n) => n.id === 'tool:mcp__detection__list_alerts')
    expect(tool?.data).toMatchObject({ kind: 'tool', label: 'list_alerts', detail: 'detection' })
    const detection = nodes.find((n) => n.id === 'agent:detection')!
    expect(tool!.position.x).toBe(detection.position.x)
    expect(tool!.position.y).toBeGreaterThan(detection.position.y)
    expect(edges.find((e) => e.id === 'edge:detection->tool:mcp__detection__list_alerts')).toMatchObject({
      source: 'agent:detection',
      target: 'tool:mcp__detection__list_alerts',
    })
    expect(edges.find((e) => e.id === 'edge:triage->tool:mcp__exposure__asset_exposure')).toBeDefined()
  })

  it('highlights the running agent, the active tool and the current phase', () => {
    const state = reduceAll(initialState, [
      ev('transition', { from: '02_detection', to: '03_triage', reason: 'r' }),
      ev('phase_started', { agent: 'triage' }),
      call('triage', 'b', 'exposure', 'asset_exposure'),
    ])
    const { nodes, edges } = buildGraph(state)
    expect(nodes.find((n) => n.id === 'agent:triage')?.data.status).toBe('running')
    expect(nodes.find((n) => n.id === 'agent:triage')?.data.current).toBe(true)
    expect(nodes.find((n) => n.id === 'tool:mcp__exposure__asset_exposure')?.data.status).toBe('running')
    expect(edges.find((e) => e.id === 'edge:triage->tool:mcp__exposure__asset_exposure')?.animated).toBe(true)
    expect(edges.find((e) => e.id === 'edge:orchestrator->triage')?.animated).toBe(true)
  })

  it('passes pulse counters to nodes and edges for the animations', () => {
    const state = reduceAll(initialState, [call('detection', 'a', 'detection', 'list_alerts'), call('detection', 'c', 'detection', 'list_alerts')])
    const { nodes, edges } = buildGraph(state)
    expect(nodes.find((n) => n.id === 'tool:mcp__detection__list_alerts')?.data.pulse).toBe(2)
    expect(edges.find((e) => e.id === 'edge:detection->tool:mcp__detection__list_alerts')?.data?.pulse).toBe(2)
  })
})

describe('thinking bubble data', () => {
  const agentNode = (state: Parameters<typeof buildGraph>[0], id: string) => buildGraph(state).nodes.find((n) => n.id === id)!

  it('gives a running agent its latest text, cut with "..." when long', () => {
    const long = 'Checking the failed SSH logins from 172.30.0.2 against the victim host and the previous hour. '.repeat(3)
    const state = reduceAll(initialState, [ev('phase_started', { agent: 'triage' }), ev('agent_text', { agent: 'triage', text: long })])
    const thought = agentNode(state, 'agent:triage').data.thought as string
    expect(thought.endsWith('...')).toBe(true)
    expect(thought.length).toBeLessThanOrEqual(100)
    expect(thought.startsWith('Checking the failed SSH logins')).toBe(true)
  })

  it('shows the latest tool call when it came after the text, and only the first line of a text', () => {
    const state = reduceAll(initialState, [
      ev('phase_started', { agent: 'triage' }),
      ev('agent_text', { agent: 'triage', text: 'line one\nline two' }),
    ])
    expect(agentNode(state, 'agent:triage').data.thought).toBe('line one...')
    const next = reduceAll(state, [call('triage', 't1', 'wazuh', 'search_alerts')])
    expect(agentNode(next, 'agent:triage').data.thought).toBe('Calling search_alerts...')
  })

  it('has no bubble when the agent is not running, has said nothing, or the node is not an agent', () => {
    const idle = reduceAll(initialState, [ev('agent_text', { agent: 'triage', text: 'old thought' })])
    expect(agentNode(idle, 'agent:triage').data.thought).toBeNull()
    const quiet = reduceAll(initialState, [ev('phase_started', { agent: 'triage' })])
    expect(agentNode(quiet, 'agent:triage').data.thought).toBeNull()
    const done = reduceAll(initialState, [
      ev('phase_started', { agent: 'triage' }),
      ev('agent_text', { agent: 'triage', text: 'thinking' }),
      ev('phase_finished', { agent: 'triage', ok: true, turns: 1, cost_usd: 0 }),
    ])
    expect(agentNode(done, 'agent:triage').data.thought).toBeNull()
    expect(agentNode(done, 'gate:policy').data.thought).toBeUndefined()
  })

  it('tells each agent node which agent it is', () => {
    expect(agentNode(initialState, 'agent:response').data.agent).toBe('response')
  })
})
