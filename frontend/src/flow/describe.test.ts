import { describe as suite, expect, it } from 'vitest'
import { describe } from './describe'
import type { BlueFlowEvent } from './events'

function event(kind: string, data: Record<string, unknown>): BlueFlowEvent {
  return { seq: 1, at: '2026-12-06T12:00:00+00:00', kind, run_id: 'r1', incident_id: 'i1', phase: null, data }
}

suite('describe (closure events)', () => {
  it('shows the evidence hash and the notification deadline', () => {
    const line = describe(
      event('evidence_recorded', { sha256: 'a'.repeat(64), notification_due: '2026-12-08T12:00:00+00:00' }),
    )
    expect(line).toBe('Evidence recorded, sha256 aaaaaaaaaaaaaaaa…; notification due 2026-12-08T12:00:00+00:00')
  })

  it('says when no notification is needed', () => {
    expect(describe(event('evidence_recorded', { sha256: 'b'.repeat(64), notification_due: null }))).toBe(
      'Evidence recorded, sha256 bbbbbbbbbbbbbbbb…; no notification needed',
    )
  })

  it('counts the lessons and shows the first one', () => {
    const line = describe(event('lessons_recorded', { items: ['closed without response: benign (low)', 'x'] }))
    expect(line).toBe('2 lesson(s): closed without response: benign (low)')
  })
})
