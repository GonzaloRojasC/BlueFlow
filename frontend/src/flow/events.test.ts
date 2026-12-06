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

describe('report messages', () => {
  const item = { path: 'eval/eval-x.md', kind: 'eval', size: 12, modified: '2026-12-06T12:00:00+00:00' }

  it('reads the list and a document', () => {
    expect(parseServerMessage(JSON.stringify({ type: 'reports', items: [item] }))).toEqual({ type: 'reports', items: [item] })
    const doc = { path: 'eval/eval-x.md', kind: 'eval', size: 12, truncated: false, content: '# x' }
    expect(parseServerMessage(JSON.stringify({ type: 'report', ...doc }))).toEqual({ type: 'report', doc })
    expect(parseServerMessage(JSON.stringify({ type: 'report_error', path: 'x', error: 'invalid report path' }))).toEqual({
      type: 'report_error',
      path: 'x',
      error: 'invalid report path',
    })
  })

  it('drops list entries with a wrong shape or an unknown kind', () => {
    const parsed = parseServerMessage(
      JSON.stringify({ type: 'reports', items: [item, { ...item, kind: 'shell' }, { ...item, path: 5 }, { ...item, size: 'big' }, null] }),
    )
    expect(parsed).toEqual({ type: 'reports', items: [item] })
  })

  it.each([
    '{"type":"reports","items":"nope"}',
    '{"type":"report","path":"x","kind":"eval","size":1,"truncated":false}',
    '{"type":"report","path":"x","kind":"shell","size":1,"truncated":false,"content":""}',
    '{"type":"report_error","path":5,"error":"x"}',
  ])('rejects %s', (raw) => {
    expect(parseServerMessage(raw)).toBeNull()
  })
})

describe('dashboard messages', () => {
  const data = {
    generated_at: '2026-12-06T12:00:00+00:00',
    since_minutes: 60,
    hosts: [{ name: 'victim', ip: '172.30.0.10', role: 'monitored', alerts: 1, as_source: 0, vulnerabilities: 2 }],
    hosts_hidden: 0,
    links: [{ source: '172.30.0.2', target: '172.30.0.10', port: 22, service: 'ssh', count: 4 }],
    alerts: {
      total: 1,
      truncated: false,
      by_level: { low: 1, medium: 0, high: 0 },
      by_rule: [{ rule_id: '5710', description: 'd', level: 5, count: 1 }],
      by_source: [{ src_ip: '172.30.0.2', count: 1 }],
      by_agent: [{ agent: 'victim', count: 1 }],
      ports: [{ port: 22, service: 'ssh', count: 1 }],
    },
    vulnerabilities: {
      total: 1,
      by_severity: { critical: 0, high: 1, medium: 0, low: 0 },
      top: [{ cve: 'CVE-2024-0001', severity: 'High', cvss: 7.5, agent: 'victim', package: 'p', epss: null, in_kev: false }],
      kev_count: 0,
      max_epss: null,
      enrichment: 'ok',
    },
    containments: [],
    errors: {},
  }

  it('parses a snapshot and a failure', () => {
    expect(parseServerMessage(JSON.stringify({ type: 'dashboard', data }))).toEqual({ type: 'dashboard', data })
    expect(parseServerMessage(JSON.stringify({ type: 'dashboard_error', error: 'nope' }))).toEqual({ type: 'dashboard_error', error: 'nope' })
  })

  it('drops snapshots whose shape is wrong, instead of passing them on', () => {
    const bad = [
      null,
      'x',
      {},
      { ...data, hosts: 'nope' },
      { ...data, hosts_hidden: '0' },
      { ...data, alerts: { ...data.alerts, total: '1' } },
      { ...data, alerts: { ...data.alerts, by_level: { low: 1 } } },
      { ...data, vulnerabilities: { ...data.vulnerabilities, enrichment: 'maybe' } },
      { ...data, containments: 'none' },
      { ...data, errors: { alerts: 5 } },
    ]
    for (const value of bad) expect(parseServerMessage(JSON.stringify({ type: 'dashboard', data: value }))).toBeNull()
    expect(parseServerMessage(JSON.stringify({ type: 'dashboard_error' }))).toBeNull()
  })

  it('keeps only well-formed rows inside the lists', () => {
    const mixed = { ...data, hosts: [...data.hosts, { name: 5 }], links: [...data.links, 'junk'] }
    const parsed = parseServerMessage(JSON.stringify({ type: 'dashboard', data: mixed }))
    expect(parsed).toEqual({ type: 'dashboard', data })
  })
})
