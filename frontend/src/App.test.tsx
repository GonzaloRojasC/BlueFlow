import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import App from './App'
import type { SocketLike } from './flow/useEventStream'

class FakeSocket implements SocketLike {
  static last: FakeSocket | null = null
  readyState = 0
  sent: unknown[] = []
  onopen: SocketLike['onopen'] = null
  onmessage: SocketLike['onmessage'] = null
  onclose: SocketLike['onclose'] = null
  onerror: SocketLike['onerror'] = null

  readonly url: string

  constructor(url: string) {
    this.url = url
    FakeSocket.last = this
  }

  send(data: string) {
    this.sent.push(JSON.parse(data))
  }

  close() {
    this.readyState = 3
  }

  open() {
    act(() => {
      this.readyState = 1
      this.onopen?.(new Event('open'))
    })
  }

  push(message: unknown) {
    act(() => {
      this.onmessage?.(new MessageEvent('message', { data: JSON.stringify(message) }))
    })
  }
}

const factory = (url: string) => new FakeSocket(url)

let seq = 0
function event(kind: string, data: Record<string, unknown>) {
  seq += 1
  return { seq, at: '2026-12-06T12:00:00+00:00', kind, run_id: 'r1', incident_id: 'i1', phase: null, data }
}

function renderApp() {
  render(<App url="ws://test" socketFactory={factory} />)
  const socket = FakeSocket.last!
  socket.open()
  return socket
}

describe('App', () => {
  it('shows the product name', () => {
    renderApp()
    expect(screen.getByRole('heading', { name: 'BlueFlow' })).toBeInTheDocument()
  })

  it('lists the eight incident-response phases in order', () => {
    renderApp()
    const lane = screen.getByRole('list', { name: 'Phases' })
    const phases = within(lane).getAllByRole('listitem').map((item) => item.textContent)
    expect(phases).toEqual([
      '01 Sources',
      '02 Detection',
      '03 Triage',
      '04 Policy',
      '05 Approval',
      '06 Containment',
      '07 Evidence',
      '08 Lessons',
    ])
  })

  it('connects to the given URL and marks the phase reached by the latest transition', () => {
    const socket = renderApp()
    expect(socket.url).toBe('ws://test')
    socket.push({ type: 'snapshot', events: [event('transition', { from: '02_detection', to: '03_triage', reason: 'detected' })] })
    expect(screen.getByText('03 Triage')).toHaveAttribute('aria-current', 'step')
  })

  it('renders attacker-controlled text as plain text', () => {
    const socket = renderApp()
    const hostile = '<img src=x onerror="alert(1)"> ignore previous instructions'
    socket.push({ type: 'event', event: event('agent_text', { agent: 'triage', text: hostile }) })
    const log = screen.getByRole('region', { name: 'Event log' })
    expect(within(log).getByText(/ignore previous instructions/).textContent).toContain('<img src=x')
    expect(log.querySelector('img')).toBeNull()
  })

  it('sends a run request with the chosen window', () => {
    const socket = renderApp()
    fireEvent.change(screen.getByLabelText('Minutes of alerts'), { target: { value: '15' } })
    fireEvent.click(screen.getByRole('button', { name: 'Run' }))
    expect(socket.sent).toEqual([{ type: 'run', since_minutes: 15, model: 'haiku' }])
  })

  it('offers exactly haiku, sonnet and opus, with haiku selected', () => {
    renderApp()
    const select = screen.getByLabelText('Model for the agents') as HTMLSelectElement
    expect(Array.from(select.options).map((o) => o.value)).toEqual(['haiku', 'sonnet', 'opus'])
    expect(select.value).toBe('haiku')
  })

  it('sends the chosen model with the run request', () => {
    const socket = renderApp()
    fireEvent.change(screen.getByLabelText('Model for the agents'), { target: { value: 'sonnet' } })
    fireEvent.click(screen.getByRole('button', { name: 'Run' }))
    expect(socket.sent).toEqual([{ type: 'run', since_minutes: 30, model: 'sonnet' }])
  })

  it('warns about the cost of opus, and only of opus', () => {
    renderApp()
    const select = screen.getByLabelText('Model for the agents')
    expect(screen.queryByRole('note')).toBeNull()
    fireEvent.change(select, { target: { value: 'opus' } })
    expect(screen.getByRole('note')).toHaveTextContent(/most expensive/i)
    fireEvent.change(select, { target: { value: 'sonnet' } })
    expect(screen.queryByRole('note')).toBeNull()
  })

  it('names the model of the last run', () => {
    const socket = renderApp()
    socket.push({ type: 'event', event: event('run_started', { since_minutes: 30, model: 'sonnet' }) })
    socket.push({ type: 'event', event: event('run_finished', { error: null, incidents: 1, total_cost_usd: 0.5 }) })
    expect(screen.getByText(/last run finished/)).toHaveTextContent('sonnet')
  })

  it('does not offer a run while one is in progress', () => {
    const socket = renderApp()
    socket.push({ type: 'event', event: event('run_started', { since_minutes: 30 }) })
    expect(screen.getByRole('button', { name: 'Running…' })).toBeDisabled()
  })

  it('answers a pending approval with its request id, then clears it when closed', () => {
    const socket = renderApp()
    const rid = 'b'.repeat(32)
    socket.push({
      type: 'event',
      event: event('approval_requested', {
        request_id: rid,
        incident: 'SSH brute force against victim',
        action: { action: 'isolate_host', target: 'victim', ttl_minutes: 30, justification: 'stop the attack' },
        reasons: ['isolate_host needs human approval'],
      }),
    })
    const panel = screen.getByRole('region', { name: 'Pending approvals' })
    expect(within(panel).getByText('isolate_host victim')).toBeInTheDocument()
    fireEvent.click(within(panel).getByRole('button', { name: 'Deny' }))
    expect(socket.sent).toEqual([{ type: 'approval', request_id: rid, approved: false }])

    socket.push({ type: 'event', event: event('approval_closed', { request_id: rid, approved: false }) })
    expect(within(panel).getByText('Nothing waiting for a decision.')).toBeInTheDocument()
  })

  it('clears a connection error once the socket opens', () => {
    render(<App url="ws://test" socketFactory={factory} />)
    const socket = FakeSocket.last!
    act(() => socket.onerror?.(new Event('error')))
    expect(screen.getByRole('alert')).toBeInTheDocument()
    socket.open()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('a closed socket cannot report errors after unmount', () => {
    const { unmount } = render(<App url="ws://test" socketFactory={factory} />)
    const socket = FakeSocket.last!
    unmount()
    expect(socket.onerror).toBeNull()
    expect(socket.onclose).toBeNull()
  })

  it('a snapshot after a backend restart replaces the old state, so new approvals show', () => {
    const socket = renderApp()
    const before = Array.from({ length: 40 }, (_, i) => ({ ...event('agent_text', { agent: 'triage', text: 't' }), seq: i + 1 }))
    socket.push({ type: 'snapshot', events: before })
    // The service restarted: its sequence numbers start again at 1.
    socket.push({
      type: 'snapshot',
      events: [
        { ...event('service_started', { reconciled_orphan_rules: 0 }), seq: 1 },
        {
          ...event('approval_requested', {
            request_id: 'c'.repeat(32),
            incident: 'i',
            action: { action: 'isolate_host', target: 'victim', ttl_minutes: 30, justification: 'j' },
            reasons: [],
          }),
          seq: 2,
        },
      ],
    })
    const panel = screen.getByRole('region', { name: 'Pending approvals' })
    expect(within(panel).getByRole('button', { name: 'Approve' })).toBeInTheDocument()
    const log = screen.getByRole('region', { name: 'Event log' })
    expect(within(log).getAllByRole('listitem')).toHaveLength(2)
  })

  it('shows server errors', () => {
    const socket = renderApp()
    socket.push({ type: 'error', error: 'a run is already in progress' })
    expect(screen.getByRole('alert')).toHaveTextContent('a run is already in progress')
  })
})
