import { describe, expect, it } from 'vitest'
import type { BlueFlowEvent } from './events'
import { MAX_LOG, initialState, reduce, reduceAll } from './state'

let seq = 0
function ev(kind: string, data: Record<string, unknown> = {}, extra: Partial<BlueFlowEvent> = {}): BlueFlowEvent {
  seq += 1
  return {
    seq,
    at: '2026-12-06T12:00:00+00:00',
    kind,
    run_id: 'r1',
    incident_id: null,
    phase: null,
    data,
    ...extra,
  }
}

describe('reduce', () => {
  it('follows the current phase from transitions', () => {
    const state = reduceAll(initialState, [
      ev('transition', { from: '01_sources', to: '02_detection', reason: 'r' }, { phase: '02_detection' }),
      ev('transition', { from: '02_detection', to: '03_triage', reason: 'r' }, { phase: '03_triage' }),
    ])
    expect(state.activePhase).toBe('triage')
    expect(state.pulses['edge:detection->triage']).toBe(1)
  })

  it('marks closed incidents as having no active phase', () => {
    const state = reduce(initialState, ev('transition', { from: '08_lessons', to: 'closed', reason: 'r' }))
    expect(state.activePhase).toBeNull()
  })

  it('tracks agent runs, usage and failures', () => {
    const state = reduceAll(initialState, [
      ev('phase_started', { agent: 'detection' }),
      ev('phase_finished', { agent: 'detection', ok: true, turns: 3, cost_usd: 0.01 }),
      ev('phase_started', { agent: 'triage' }),
    ])
    expect(state.agents.detection).toMatchObject({ status: 'ok', runs: 1, turns: 3 })
    expect(state.agents.triage.status).toBe('running')
    expect(state.activeAgent).toBe('triage')

    const failed = reduce(state, ev('phase_finished', { agent: 'triage', ok: false, error: 'max turns' }))
    expect(failed.agents.triage.status).toBe('failed')
    expect(failed.activeAgent).toBeNull()
  })

  it('tracks tool calls until their result arrives', () => {
    const call = ev('tool_call', {
      agent: 'detection',
      tool_use_id: 'tu1',
      tool: 'mcp__detection__list_alerts',
      server: 'detection',
      name: 'list_alerts',
      input: { limit: 5 },
    })
    const during = reduce(initialState, call)
    const key = 'tool:mcp__detection__list_alerts'
    expect(during.tools[key]).toMatchObject({ name: 'list_alerts', server: 'detection', agent: 'detection', calls: 1, active: true })
    expect(during.pulses['edge:detection->' + key]).toBe(1)

    const after = reduce(during, ev('tool_result', { agent: 'detection', tool_use_id: 'tu1', content: 'x', is_error: true }))
    expect(after.tools[key]).toMatchObject({ active: false, errors: 1 })
  })

  it('ignores the internal StructuredOutput tool in the graph', () => {
    const state = reduce(
      initialState,
      ev('tool_call', { agent: 'triage', tool_use_id: 't', tool: 'StructuredOutput', server: null, name: 'StructuredOutput', input: {} }),
    )
    expect(Object.keys(state.tools)).toEqual([])
  })

  it('keeps pending approvals until they are closed', () => {
    const asked = reduce(
      initialState,
      ev('approval_requested', {
        request_id: 'a'.repeat(32),
        incident: 'SSH brute force',
        action: { action: 'isolate_host', target: 'victim', ttl_minutes: 30, justification: 'j' },
        reasons: ['isolate_host needs approval'],
      }),
    )
    expect(asked.approvals.map((a) => a.requestId)).toEqual(['a'.repeat(32)])
    expect(asked.approvals[0].action.action).toBe('isolate_host')
    const closed = reduce(asked, ev('approval_closed', { request_id: 'a'.repeat(32), approved: false }))
    expect(closed.approvals).toEqual([])
  })

  it('records run status and cost', () => {
    const running = reduce(initialState, ev('run_started', { since_minutes: 30 }))
    expect(running.run).toMatchObject({ id: 'r1', status: 'running' })
    const done = reduce(running, ev('run_finished', { error: null, incidents: 1, total_cost_usd: 0.02 }))
    expect(done.run).toMatchObject({ status: 'finished', costUsd: 0.02, incidents: 1 })
    const failed = reduce(running, ev('run_failed', { error: 'indexer down' }))
    expect(failed.run?.status).toBe('failed')
  })

  it('drops events it has already seen (snapshot overlap)', () => {
    const first = ev('phase_started', { agent: 'detection' })
    const state = reduceAll(initialState, [first, first])
    expect(state.agents.detection.runs).toBe(0)
    expect(state.log).toHaveLength(1)
  })

  it('caps the event log', () => {
    const many = Array.from({ length: MAX_LOG + 25 }, () => ev('agent_text', { agent: 'triage', text: 't' }))
    const state = reduceAll(initialState, many)
    expect(state.log).toHaveLength(MAX_LOG)
    expect(state.log[state.log.length - 1].seq).toBe(many[many.length - 1].seq)
  })

  it('tolerates malformed data without throwing', () => {
    const odd = [
      ev('transition', { to: 42 }),
      ev('phase_started', {}),
      ev('tool_call', { tool: null }),
      ev('approval_requested', { request_id: 5 }),
      ev('unknown_kind', { x: 1 }),
    ]
    expect(() => reduceAll(initialState, odd)).not.toThrow()
  })
})
