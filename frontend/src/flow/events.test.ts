import { describe, expect, it } from 'vitest'
import { parseServerMessage } from './events'

const event = {
  seq: 1,
  at: '2026-12-06T12:00:00+00:00',
  kind: 'run_started',
  run_id: 'r1',
  incident_id: null,
  phase: null,
  data: { since_minutes: 30 },
}

describe('parseServerMessage', () => {
  it('reads snapshots, events, acks and errors', () => {
    expect(parseServerMessage(JSON.stringify({ type: 'snapshot', events: [event] }))).toEqual({ type: 'snapshot', events: [event] })
    expect(parseServerMessage(JSON.stringify({ type: 'event', event }))).toEqual({ type: 'event', event })
    expect(parseServerMessage(JSON.stringify({ type: 'ack', run: 'started' }))).toEqual({ type: 'ack', run: 'started' })
    expect(parseServerMessage(JSON.stringify({ type: 'error', error: 'busy' }))).toEqual({ type: 'error', error: 'busy' })
  })

  it.each([
    'not json',
    '[]',
    '{"type":"event"}',
    '{"type":"event","event":{"seq":"1","kind":"x","data":{}}}',
    '{"type":"snapshot","events":"nope"}',
    '{"type":"shell"}',
  ])('rejects %s', (raw) => {
    expect(parseServerMessage(raw)).toBeNull()
  })

  it('drops malformed events inside a snapshot', () => {
    const parsed = parseServerMessage(JSON.stringify({ type: 'snapshot', events: [event, { seq: 'x' }] }))
    expect(parsed).toEqual({ type: 'snapshot', events: [event] })
  })
})
