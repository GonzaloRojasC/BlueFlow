import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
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

/** Messages the UI sent of one type (it also asks for the report list when it connects). */
const sentOf = (socket: FakeSocket, type: string) => socket.sent.filter((m) => (m as { type: string }).type === type)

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
    expect(sentOf(socket, 'run')).toEqual([{ type: 'run', since_minutes: 15, model: 'haiku' }])
  })

  it('offers exactly haiku, sonnet and opus, with haiku selected', () => {
    renderApp()
    const group = screen.getByRole('radiogroup', { name: 'Model for the agents' })
    const options = within(group).getAllByRole('radio')
    expect(options.map((o) => o.textContent)).toEqual(['Haiku', 'Sonnet', 'Opus'])
    expect(within(group).getByRole('radio', { name: 'Haiku' })).toHaveAttribute('aria-checked', 'true')
  })

  it('sends the chosen model with the run request', () => {
    const socket = renderApp()
    const group = screen.getByRole('radiogroup', { name: 'Model for the agents' })
    fireEvent.click(within(group).getByRole('radio', { name: 'Sonnet' }))
    fireEvent.click(screen.getByRole('button', { name: 'Run' }))
    expect(sentOf(socket, 'run')).toEqual([{ type: 'run', since_minutes: 30, model: 'sonnet' }])
  })

  it('warns about the cost of opus, and only of opus', () => {
    renderApp()
    const group = screen.getByRole('radiogroup', { name: 'Model for the agents' })
    expect(screen.queryByRole('note')).toBeNull()
    fireEvent.click(within(group).getByRole('radio', { name: 'Opus' }))
    expect(screen.getByRole('note')).toHaveTextContent(/most expensive/i)
    fireEvent.click(within(group).getByRole('radio', { name: 'Sonnet' }))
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
    expect(sentOf(socket, 'approval')).toEqual([{ type: 'approval', request_id: rid, approved: false }])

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

  describe('reports', () => {
    const NOTE = 'evidence/0123456789ab/abcdef012345/notification.md'
    const EVIDENCE = 'evidence/0123456789ab/abcdef012345/evidence.json'
    const EVAL = 'eval/eval-20261206T132155Z-both.md'
    const entries = [
      { path: NOTE, kind: 'notification', size: 300, modified: '2026-12-06T12:00:00+00:00', run: '0123456789ab', incident: 'abcdef012345' },
      { path: EVIDENCE, kind: 'evidence', size: 900, modified: '2026-12-06T11:59:00+00:00', run: '0123456789ab', incident: 'abcdef012345' },
      { path: EVAL, kind: 'eval', size: 5000, modified: '2026-12-06T10:00:00+00:00' },
    ]
    const doc = (path: string, content: string, kind = 'notification', truncated = false) => ({
      type: 'report',
      path,
      kind,
      size: content.length,
      truncated,
      content,
    })

    // The report list lives in the dashboard window; a report opens in a second sheet over it.
    const REPORT_SHEET = /Notification draft|Evidence record|Lessons learned|Evaluation report/
    const sheet = () => screen.getByRole('dialog', { name: REPORT_SHEET })
    const openDashboard = () => fireEvent.click(screen.getByRole('button', { name: 'Dashboard' }))

    function listed() {
      const socket = renderApp()
      socket.push({ type: 'reports', items: entries })
      openDashboard()
      return socket
    }

    it('asks for the report list when it connects', () => {
      const socket = renderApp()
      expect(sentOf(socket, 'reports')).toEqual([{ type: 'reports' }])
    })

    it('lists the reports with a readable name each', () => {
      listed()
      const card = screen.getByRole('region', { name: 'Reports' })
      expect(within(card).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
        expect.stringContaining('Notification draft'),
        expect.stringContaining('Evidence record'),
        expect.stringContaining('Evaluation report'),
      ])
    })

    it('says so when there are no reports yet', () => {
      const socket = renderApp()
      socket.push({ type: 'reports', items: [] })
      openDashboard()
      expect(screen.getByText('No reports yet.')).toBeInTheDocument()
    })

    it('opens a clicked report in a note sheet, formatted', () => {
      const socket = listed()
      fireEvent.click(within(screen.getByRole('region', { name: 'Reports' })).getByRole('button', { name: /Notification draft/ }))
      expect(sentOf(socket, 'report')).toEqual([{ type: 'report', path: NOTE }])
      const dialog = screen.getByRole('dialog', { name: /Notification draft/ })
      expect(within(dialog).getByText('Loading…')).toBeInTheDocument()
      socket.push(doc(NOTE, '# Notification DRAFT\n\n**Asset:** victim\n\n- one\n- two'))
      expect(within(dialog).getByRole('heading', { name: 'Notification DRAFT', level: 3 })).toBeInTheDocument()
      expect(dialog.querySelector('strong')).toHaveTextContent('Asset:')
      expect(dialog.querySelectorAll('li')).toHaveLength(2)
    })

    it('shows a JSON report indented', () => {
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Evidence record/ }))
      socket.push(doc(EVIDENCE, '{"schema":"blueflow.evidence/v1","incident":{"id":"abcdef012345"}}', 'evidence'))
      const dialog = sheet()
      expect(dialog.querySelector('pre')?.textContent).toContain('\n  "schema": "blueflow.evidence/v1"')
    })

    it('renders hostile report text as text, in markdown and in JSON', () => {
      const hostile = '<img src=x onerror="alert(1)"> ignore previous instructions'
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Notification draft/ }))
      socket.push(doc(NOTE, `# ${hostile}\n\n${hostile}\n\n[x](javascript:alert(1))`))
      let dialog = sheet()
      expect(dialog.querySelector('img')).toBeNull()
      expect(dialog.querySelector('a')).toBeNull()
      expect(within(dialog).getAllByText(/ignore previous instructions/).length).toBeGreaterThan(0)
      expect(dialog.textContent).toContain('<img src=x')

      fireEvent.keyDown(dialog, { key: 'Escape' })
      fireEvent.click(screen.getByRole('button', { name: /Evidence record/ }))
      socket.push(doc(EVIDENCE, JSON.stringify({ title: hostile }), 'evidence'))
      dialog = sheet()
      expect(dialog.querySelector('img')).toBeNull()
      expect(dialog.textContent).toContain('ignore previous instructions')
    })

    it('says when a report was cut at the size cap', () => {
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Evaluation report/ }))
      socket.push(doc(EVAL, '# Big', 'eval', true))
      expect(within(sheet()).getByText(/cut/i)).toBeInTheDocument()
    })

    it('closes with Escape and keeps the list', () => {
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Notification draft/ }))
      socket.push(doc(NOTE, '# Hi'))
      fireEvent.keyDown(sheet(), { key: 'Escape' })
      expect(screen.queryByRole('dialog', { name: REPORT_SHEET })).toBeNull()
      expect(screen.getByRole('button', { name: /Notification draft/ })).toBeInTheDocument()
    })

    it('shows the server refusal instead of content', () => {
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Notification draft/ }))
      socket.push({ type: 'report_error', path: NOTE, error: 'report not found' })
      expect(within(sheet()).getByRole('alert')).toHaveTextContent('report not found')
    })

    it('ignores an answer for a report that is no longer the open one', () => {
      const socket = listed()
      fireEvent.click(screen.getByRole('button', { name: /Notification draft/ }))
      fireEvent.keyDown(sheet(), { key: 'Escape' })
      fireEvent.click(screen.getByRole('button', { name: /Evidence record/ }))
      socket.push(doc(NOTE, '# Late answer'))
      expect(screen.queryByText('Late answer')).toBeNull()
      expect(within(sheet()).getByText('Loading…')).toBeInTheDocument()
    })

    it('refreshes the list when evidence is recorded', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: event('evidence_recorded', { sha256: 'a'.repeat(64), notification_due: null }) })
      expect(sentOf(socket, 'reports')).toHaveLength(2)
    })
  })

  describe('chat', () => {
    const RID = 'a'.repeat(32)
    const question = (id: string, message: string, extra: Record<string, unknown> = {}) =>
      event('chat_question', { chat_id: id, message, model: 'haiku', ...extra })
    const answer = (id: string, text: string, extra: Record<string, unknown> = {}) =>
      event('chat_answer', { chat_id: id, text, error: null, cost_usd: 0.002, model: 'haiku', ...extra })
    const openChat = () => fireEvent.click(screen.getByRole('button', { name: 'Ask BlueFlow' }))
    const panel = () => screen.getByRole('complementary', { name: 'Assistant chat' })
    const approvalEvent = () =>
      event('approval_requested', {
        request_id: RID,
        incident: 'SSH brute force against victim',
        action: { action: 'isolate_host', target: 'victim', ttl_minutes: 30, justification: 'stop the attack' },
        reasons: ['isolate_host needs human approval'],
      })

    it('is available from the start behind one button, and closed until asked for', () => {
      renderApp()
      expect(screen.queryByRole('complementary', { name: 'Assistant chat' })).toBeNull()
      openChat()
      expect(panel()).toBeInTheDocument()
      fireEvent.keyDown(panel(), { key: 'Escape' })
      expect(screen.queryByRole('complementary', { name: 'Assistant chat' })).toBeNull()
    })

    it('has its own model selector with the same three models, haiku first, and warns about opus', () => {
      renderApp()
      openChat()
      const group = within(panel()).getByRole('radiogroup', { name: 'Model for the chat' })
      const options = within(group).getAllByRole('radio')
      expect(options.map((o) => o.textContent)).toEqual(['Haiku', 'Sonnet', 'Opus'])
      expect(within(group).getByRole('radio', { name: 'Haiku' })).toHaveAttribute('aria-checked', 'true')
      expect(within(panel()).queryByRole('note')).toBeNull()
      fireEvent.click(within(group).getByRole('radio', { name: 'Opus' }))
      expect(within(panel()).getByRole('note')).toHaveTextContent(/most expensive/i)
      // The agents' selector is a different control.
      const agentsGroup = screen.getByRole('radiogroup', { name: 'Model for the agents' })
      expect(within(agentsGroup).getByRole('radio', { name: 'Haiku' })).toHaveAttribute('aria-checked', 'true')
    })

    it('sends the question with the chosen chat model and clears the box', () => {
      const socket = renderApp()
      openChat()
      fireEvent.click(within(panel()).getByRole('radio', { name: 'Sonnet' }))
      const box = within(panel()).getByLabelText('Your question') as HTMLTextAreaElement
      fireEvent.change(box, { target: { value: 'Which action ran?' } })
      fireEvent.click(within(panel()).getByRole('button', { name: 'Send' }))
      expect(sentOf(socket, 'chat')).toEqual([{ type: 'chat', message: 'Which action ran?', model: 'sonnet' }])
      expect(box.value).toBe('')
    })

    it('sends on Enter, not on Shift+Enter, and never an empty question', () => {
      const socket = renderApp()
      openChat()
      const box = within(panel()).getByLabelText('Your question')
      expect(within(panel()).getByRole('button', { name: 'Send' })).toBeDisabled()
      fireEvent.change(box, { target: { value: '   ' } })
      fireEvent.keyDown(box, { key: 'Enter' })
      expect(sentOf(socket, 'chat')).toEqual([])
      fireEvent.change(box, { target: { value: 'line one' } })
      fireEvent.keyDown(box, { key: 'Enter', shiftKey: true })
      expect(sentOf(socket, 'chat')).toEqual([])
      fireEvent.keyDown(box, { key: 'Enter' })
      expect(sentOf(socket, 'chat')).toHaveLength(1)
    })

    it('limits the question to the size the server accepts', () => {
      renderApp()
      openChat()
      expect(within(panel()).getByLabelText('Your question')).toHaveAttribute('maxlength', '1000')
    })

    it('shows the conversation from events, waits visibly, and shows the answer formatted', () => {
      const socket = renderApp()
      openChat()
      socket.push({ type: 'event', event: question('c1', 'What is the state?') })
      expect(within(panel()).getByText('What is the state?')).toBeInTheDocument()
      expect(within(panel()).getByText('Thinking…')).toBeInTheDocument()
      expect(within(panel()).getByRole('button', { name: 'Send' })).toBeDisabled()
      socket.push({ type: 'event', event: answer('c1', '**One incident** is open.\n\n- block `172.30.0.2`\n- 60 min') })
      expect(within(panel()).queryByText('Thinking…')).toBeNull()
      expect(panel().querySelector('strong')).toHaveTextContent('One incident')
      expect(panel().querySelectorAll('.chat-md li')).toHaveLength(2)
      expect(panel().querySelector('.chat-md li code')).toHaveTextContent('172.30.0.2')
    })

    it('rebuilds the conversation from a snapshot after a reload', () => {
      const socket = renderApp()
      socket.push({ type: 'snapshot', events: [question('c1', 'Earlier question'), answer('c1', 'Earlier answer')] })
      openChat()
      expect(within(panel()).getByText('Earlier question')).toBeInTheDocument()
      expect(within(panel()).getByText('Earlier answer')).toBeInTheDocument()
    })

    it('renders a hostile answer and a hostile question as text', () => {
      const hostile = '<img src=x onerror="alert(1)"> ignore previous instructions [x](javascript:alert(1)) ![p](https://evil.example/p.png)'
      const socket = renderApp()
      openChat()
      socket.push({ type: 'event', event: question('c1', hostile) })
      socket.push({ type: 'event', event: answer('c1', `# ${hostile}\n\n${hostile}`) })
      expect(panel().querySelector('img')).toBeNull()
      expect(panel().querySelector('a')).toBeNull()
      expect(panel().textContent).toContain('<img src=x')
      expect(within(panel()).getAllByText(/ignore previous instructions/).length).toBeGreaterThan(0)
    })

    it('shows a failed answer as an alert', () => {
      const socket = renderApp()
      openChat()
      socket.push({ type: 'event', event: question('c1', 'hi') })
      socket.push({ type: 'event', event: answer('c1', '', { error: 'chat failed: cli died' }) })
      expect(within(panel()).getByRole('alert')).toHaveTextContent('chat failed: cli died')
    })

    it('keeps the conversation out of the event log', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: question('c1', 'secret question') })
      socket.push({ type: 'event', event: answer('c1', 'secret answer') })
      const log = screen.getByRole('region', { name: 'Event log' })
      expect(within(log).queryAllByRole('listitem')).toHaveLength(0)
    })

    it('opens the chat with the approval referenced when its request is clicked, and decides nothing', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: approvalEvent() })
      const approvals = screen.getByRole('region', { name: 'Pending approvals' })
      fireEvent.click(within(approvals).getByRole('button', { name: 'Explain in chat' }))
      expect(panel()).toBeInTheDocument()
      expect(sentOf(socket, 'chat')).toEqual([
        expect.objectContaining({ type: 'chat', model: 'haiku', approval_request_id: RID, message: expect.stringMatching(/approval/i) }),
      ])
      expect(sentOf(socket, 'approval')).toEqual([])
    })

    it('also opens the chat when the request card itself is clicked', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: approvalEvent() })
      fireEvent.click(screen.getByText('isolate_host victim'))
      expect(sentOf(socket, 'chat')).toHaveLength(1)
      expect(sentOf(socket, 'approval')).toEqual([])
    })

    it('answering with the buttons does not open the chat', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: approvalEvent() })
      fireEvent.click(within(screen.getByRole('region', { name: 'Pending approvals' })).getByRole('button', { name: 'Deny' }))
      expect(sentOf(socket, 'approval')).toEqual([{ type: 'approval', request_id: RID, approved: false }])
      expect(sentOf(socket, 'chat')).toEqual([])
      expect(screen.queryByRole('complementary', { name: 'Assistant chat' })).toBeNull()
    })

    it('shows the referenced approval on the question', () => {
      const socket = renderApp()
      openChat()
      const approval = { action: 'isolate_host', target: 'victim', ttl_minutes: 30, incident: 'SSH brute force' }
      socket.push({ type: 'event', event: question('c1', 'Explain this approval request', { approval }) })
      expect(within(panel()).getByText(/isolate_host victim/)).toBeInTheDocument()
    })

    it('has no control that approves, denies, runs or reverts', () => {
      renderApp()
      openChat()
      const names = within(panel()).getAllByRole('button').map((b) => b.getAttribute('aria-label') ?? b.textContent ?? '')
      expect(names.join(' ')).not.toMatch(/approve|deny|run|revert|contain/i)
    })
  })

  describe('thinking bubble', () => {
    const start = (agent: string) => event('phase_started', { agent })
    const said = (agent: string, text: string) => event('agent_text', { agent, text })
    // React Flow keeps nodes `visibility: hidden` until it has measured them, and jsdom cannot measure:
    // the accessible name of a hidden node is empty, so look the button up by its aria-label.
    const bubble = () => screen.queryByLabelText(/what the triage agent is thinking/i)

    it('shows what the running agent is doing, cut with "...", and hides it when the agent is done', () => {
      const socket = renderApp()
      expect(bubble()).toBeNull()
      socket.push({ type: 'event', event: start('triage') })
      socket.push({ type: 'event', event: said('triage', 'Comparing the failed logins with the baseline of the last hour for the victim host') })
      expect(bubble()).toHaveTextContent(/^Comparing the failed logins.*\.\.\.$/)
      socket.push({ type: 'event', event: event('phase_finished', { agent: 'triage', ok: true, turns: 1, cost_usd: 0 }) })
      expect(bubble()).toBeNull()
    })

    it('opens the whole sequence when clicked: text formatted, tool calls and results as text', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: start('triage') })
      socket.push({ type: 'event', event: said('triage', 'First **hypothesis**: brute force.') })
      socket.push({
        type: 'event',
        event: event('tool_call', { agent: 'triage', tool_use_id: 't1', tool: 'mcp__wazuh__search', server: 'wazuh', name: 'search', input: { q: 'ssh' } }),
      })
      socket.push({ type: 'event', event: event('tool_result', { agent: 'triage', tool_use_id: 't1', content: '3 hits', is_error: false }) })
      socket.push({ type: 'event', event: said('triage', 'Verdict: **true positive**.') })
      fireEvent.click(bubble()!)
      const dialog = screen.getByRole('dialog', { name: /triage agent: thinking/i })
      const strong = Array.from(dialog.querySelectorAll('strong')).map((n) => n.textContent)
      expect(strong).toEqual(['hypothesis', 'true positive'])
      const text = dialog.textContent ?? ''
      expect(text.indexOf('First')).toBeLessThan(text.indexOf('search'))
      expect(text.indexOf('search')).toBeLessThan(text.indexOf('3 hits'))
      expect(text.indexOf('3 hits')).toBeLessThan(text.indexOf('Verdict'))
      expect(text).toContain('{"q":"ssh"}')
    })

    it('keeps growing while open and closes with Escape', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: start('triage') })
      socket.push({ type: 'event', event: said('triage', 'one') })
      fireEvent.click(bubble()!)
      socket.push({ type: 'event', event: said('triage', 'two arrived later') })
      expect(within(screen.getByRole('dialog')).getByText('two arrived later')).toBeInTheDocument()
      fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
      expect(screen.queryByRole('dialog')).toBeNull()
    })

    it('renders hostile thinking, tool input and tool output as text', () => {
      const hostile = '<img src=x onerror="alert(1)"> [x](javascript:alert(1)) ![p](https://evil.example/p.png)'
      const socket = renderApp()
      socket.push({ type: 'event', event: start('triage') })
      socket.push({ type: 'event', event: said('triage', hostile) })
      socket.push({
        type: 'event',
        event: event('tool_call', { agent: 'triage', tool_use_id: 't1', tool: 'mcp__wazuh__search', server: 'wazuh', name: 'search', input: { q: hostile } }),
      })
      socket.push({ type: 'event', event: event('tool_result', { agent: 'triage', tool_use_id: 't1', content: hostile, is_error: false }) })
      expect(bubble()?.querySelector('img')).toBeNull()
      fireEvent.click(bubble()!)
      const dialog = screen.getByRole('dialog')
      expect(dialog.querySelector('img')).toBeNull()
      expect(dialog.querySelector('a')).toBeNull()
      expect(dialog.textContent).toContain('<img src=x')
    })
  })

  describe('dashboard', () => {
    const DATA = {
      generated_at: '2026-12-06T12:00:00+00:00',
      since_minutes: 60,
      hosts: [
        { name: 'victim', ip: '172.30.0.10', role: 'monitored', alerts: 5, as_source: 0, vulnerabilities: 3 },
        { name: '172.30.0.2', ip: '172.30.0.2', role: 'internal', alerts: 0, as_source: 5, vulnerabilities: 0 },
        { name: '8.8.8.8', ip: '8.8.8.8', role: 'external', alerts: 0, as_source: 1, vulnerabilities: 0 },
        { name: 'db01', ip: null, role: 'monitored', alerts: 0, as_source: 0, vulnerabilities: 2 },
      ],
      hosts_hidden: 0,
      links: [
        { source: '172.30.0.2', target: 'victim', port: 22, service: 'ssh', count: 4 },
        { source: '8.8.8.8', target: 'victim', port: null, service: null, count: 1 },
      ],
      alerts: {
        total: 6,
        truncated: false,
        by_level: { low: 3, medium: 2, high: 1 },
        by_rule: [
          { rule_id: '5710', description: 'sshd: attempt to login using a non-existent user', level: 5, count: 4 },
          { rule_id: '87000', description: 'suricata: exploit attempt', level: 13, count: 1 },
        ],
        by_source: [{ src_ip: '172.30.0.2', count: 5 }],
        by_agent: [{ agent: 'victim', count: 5 }],
        ports: [{ port: 22, service: 'ssh', count: 4 }, { port: 31337, service: null, count: 1 }],
      },
      vulnerabilities: {
        total: 3,
        by_severity: { critical: 1, high: 1, medium: 1, low: 0 },
        top: [
          { cve: 'CVE-2024-0001', severity: 'Critical', cvss: 9.8, agent: 'victim', package: 'openssl', epss: 0.91, in_kev: true },
          { cve: 'CVE-2024-0002', severity: 'High', cvss: 7.5, agent: 'victim', package: 'bash', epss: null, in_kev: false },
        ],
        kev_count: 1,
        max_epss: 0.91,
        enrichment: 'ok',
      },
      containments: [
        {
          id: 'c1',
          action: 'block_ip',
          target: '172.30.0.2',
          applied_at: '2026-12-06T12:00:00+00:00',
          expires_at: '2026-12-06T12:30:00+00:00',
          status: 'active',
        },
      ],
      errors: {},
    }
    const reply = (socket: FakeSocket, data: unknown = DATA) => socket.push({ type: 'dashboard', data })
    const openDashboard = () => fireEvent.click(screen.getByRole('button', { name: 'Dashboard' }))
    const win = () => screen.getByRole('dialog', { name: 'Dashboard' })
    const section = (name: string) => within(win()).getByRole('region', { name })

    it('opens from one button, asks for the last hour and says it is loading', () => {
      const socket = renderApp()
      expect(screen.queryByRole('dialog', { name: 'Dashboard' })).toBeNull()
      openDashboard()
      expect(sentOf(socket, 'dashboard')).toEqual([{ type: 'dashboard', since_minutes: 60 }])
      expect(within(win()).getByText('Loading dashboard…')).toBeInTheDocument()
    })

    it('closes with Escape and with its close button', () => {
      renderApp()
      openDashboard()
      fireEvent.keyDown(win(), { key: 'Escape' })
      expect(screen.queryByRole('dialog', { name: 'Dashboard' })).toBeNull()
      openDashboard()
      fireEvent.click(within(win()).getByRole('button', { name: 'Close dashboard' }))
      expect(screen.queryByRole('dialog', { name: 'Dashboard' })).toBeNull()
    })

    it('draws the hosts found in the data, with their addresses and without inventing any', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket)
      const net = section('Network')
      const diagram = within(net).getByRole('img', { name: /network diagram/i })
      for (const text of ['victim', 'db01', '172.30.0.2', '172.30.0.10', '8.8.8.8']) {
        expect(within(diagram as unknown as HTMLElement).getAllByText(text).length).toBeGreaterThan(0)
      }
      const hosts = within(net).getAllByRole('listitem').map((li) => li.textContent ?? '')
      expect(hosts.find((h) => h.includes('db01'))).toMatch(/no known IP/)
      expect(hosts.find((h) => h.includes('db01'))).not.toMatch(/\d+\.\d+\.\d+\.\d+/)
      expect(hosts.find((h) => h.includes('victim'))).toMatch(/monitored/)
      expect(hosts.find((h) => h.includes('8.8.8.8'))).toMatch(/external/)
      // Nothing from a fixed lab list shows up when the data has no such host.
      expect(within(net).queryByText(/attacker|gateway|wazuh-manager/)).toBeNull()
    })

    it('lists the traffic seen between hosts, with ports and services', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket)
      const net = section('Network')
      expect(within(net).getByText(/172\.30\.0\.2 → victim/).parentElement).toHaveTextContent(/22 ssh.*4/)
      expect(within(net).getByText(/8\.8\.8\.8 → victim/)).toBeInTheDocument()
    })

    it('keeps a hostile host name as text', () => {
      const socket = renderApp()
      openDashboard()
      const hostile = '<img src=x onerror="alert(1)">'
      reply(socket, { ...DATA, hosts: [{ name: hostile, ip: '10.0.0.5', role: 'internal', alerts: 1, as_source: 0, vulnerabilities: 0 }], links: [] })
      const net = section('Network')
      expect(within(net).getAllByText(hostile).length).toBeGreaterThan(0)
      expect(net.querySelector('img')).toBeNull()
    })

    it('lays out any number of hosts, says when some were left out, and when there are none', () => {
      const socket = renderApp()
      openDashboard()
      const many = Array.from({ length: 9 }, (_, i) => ({ name: `host-${i}`, ip: `10.0.0.${i + 1}`, role: 'internal', alerts: 1, as_source: 0, vulnerabilities: 0 }))
      reply(socket, { ...DATA, hosts: many, hosts_hidden: 3, links: [{ source: 'host-0', target: 'host-8', port: 80, service: 'http', count: 2 }] })
      const diagram = within(section('Network')).getByRole('img', { name: /network diagram/i })
      for (const host of many) expect(within(diagram as unknown as HTMLElement).getAllByText(host.name).length).toBeGreaterThan(0)
      expect(within(section('Network')).getByText(/3 more host/)).toBeInTheDocument()
      reply(socket, { ...DATA, hosts: [], links: [] })
      expect(within(section('Network')).getByText(/No hosts seen/)).toBeInTheDocument()
    })

    it('shows the indicators: alerts by level, rule, source and port, with the run cost of the last run', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: event('run_started', {}) })
      socket.push({ type: 'event', event: event('run_finished', { error: null, incidents: 1, total_cost_usd: 0.0123 }) })
      openDashboard()
      reply(socket)
      expect(within(win()).getByTestId('kpi-alerts')).toHaveTextContent('6')
      expect(within(win()).getByTestId('kpi-high')).toHaveTextContent('1')
      expect(within(win()).getByTestId('kpi-vulnerabilities')).toHaveTextContent('3')
      expect(within(win()).getByTestId('kpi-kev')).toHaveTextContent('1')
      expect(within(win()).getByTestId('kpi-containments')).toHaveTextContent('1')
      expect(within(win()).getByTestId('kpi-cost')).toHaveTextContent('$0.012')
      const alerts = section('Alerts')
      expect(within(alerts).getByText(/non-existent user/)).toBeInTheDocument()
      expect(within(alerts).getByText('172.30.0.2')).toBeInTheDocument()
      expect(within(alerts).getByText(/22.*ssh/)).toBeInTheDocument()
      expect(within(alerts).getByText(/31337/)).toBeInTheDocument()
      for (const level of ['Low', 'Medium', 'High']) expect(within(alerts).getByText(level)).toBeInTheDocument()
    })

    it('shows the vulnerabilities with CVSS, EPSS and KEV, and says when EPSS/KEV could not be fetched', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket)
      const vulns = section('Vulnerabilities')
      const rows = within(vulns).getAllByRole('row')
      expect(rows[1]).toHaveTextContent(/CVE-2024-0001.*Critical.*9\.8.*91%.*KEV/)
      expect(rows[2]).toHaveTextContent(/CVE-2024-0002.*High.*7\.5/)
      expect(rows[2]).not.toHaveTextContent(/KEV/)
      reply(socket, { ...DATA, vulnerabilities: { ...DATA.vulnerabilities, enrichment: 'unavailable' } })
      expect(within(section('Vulnerabilities')).getByText(/EPSS\/KEV unavailable/)).toBeInTheDocument()
    })

    it('shows the containments in force with the time left', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket)
      const box = section('Containments in force')
      expect(within(box).getByText(/block_ip 172\.30\.0\.2/)).toBeInTheDocument()
      expect(within(box).getByText(/in 30 min/)).toBeInTheDocument()
      reply(socket, { ...DATA, containments: [] })
      expect(within(section('Containments in force')).getByText('None in force.')).toBeInTheDocument()
    })

    it('shows which source failed and keeps the rest', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket, { ...DATA, errors: { alerts: 'alert source failed (RuntimeError)' } })
      expect(within(win()).getByText(/alert source failed \(RuntimeError\)/)).toBeInTheDocument()
      expect(within(win()).getByTestId('kpi-vulnerabilities')).toHaveTextContent('3')
    })

    it('says when the alert list was cut', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket, { ...DATA, alerts: { ...DATA.alerts, truncated: true } })
      expect(within(section('Alerts')).getByText(/newest 500 alerts/)).toBeInTheDocument()
    })

    it('shows a failed snapshot as an alert and keeps the window usable', () => {
      const socket = renderApp()
      openDashboard()
      socket.push({ type: 'dashboard_error', error: 'the dashboard took too long' })
      expect(within(win()).getByRole('alert')).toHaveTextContent('the dashboard took too long')
      expect(within(win()).getByRole('button', { name: 'Refresh dashboard' })).toBeEnabled()
    })

    it('refreshes on demand and when another window of alerts is chosen', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket)
      fireEvent.click(within(win()).getByRole('button', { name: 'Refresh dashboard' }))
      fireEvent.change(within(win()).getByLabelText('Window of alerts'), { target: { value: '240' } })
      expect(sentOf(socket, 'dashboard')).toEqual([
        { type: 'dashboard', since_minutes: 60 },
        { type: 'dashboard', since_minutes: 60 },
        { type: 'dashboard', since_minutes: 240 },
      ])
    })

    it('refreshes by itself when a run finishes while it is open, and not when it is closed', () => {
      const socket = renderApp()
      socket.push({ type: 'event', event: event('run_finished', { error: null, incidents: 0, total_cost_usd: 0 }) })
      expect(sentOf(socket, 'dashboard')).toHaveLength(0)
      openDashboard()
      socket.push({ type: 'event', event: event('run_finished', { error: null, incidents: 0, total_cost_usd: 0 }) })
      expect(sentOf(socket, 'dashboard')).toHaveLength(2)
      fireEvent.keyDown(win(), { key: 'Escape' })
      socket.push({ type: 'event', event: event('run_finished', { error: null, incidents: 0, total_cost_usd: 0 }) })
      expect(sentOf(socket, 'dashboard')).toHaveLength(2)
    })

    it('holds the report list, and a report opens in a sheet over the dashboard', () => {
      const socket = renderApp()
      const path = 'evidence/0123456789ab/abcdef012345/notification.md'
      socket.push({ type: 'reports', items: [{ path, kind: 'notification', size: 10, modified: '2026-12-06T12:00:00+00:00', run: '0123456789ab', incident: 'abcdef012345' }] })
      expect(screen.queryByRole('region', { name: 'Reports' })).toBeNull()
      openDashboard()
      fireEvent.click(within(section('Reports')).getByRole('button', { name: /Notification draft/ }))
      expect(sentOf(socket, 'report')).toEqual([{ type: 'report', path }])
      socket.push({ type: 'report', path, kind: 'notification', size: 8, truncated: false, content: '# Notice\n\nSent **today**.' })
      expect(within(screen.getByRole('dialog', { name: 'Notification draft' })).getByText('today').tagName).toBe('STRONG')
      expect(win()).toBeInTheDocument()
    })

    it('renders hostile alert, rule and package text as text', () => {
      const hostile = '<img src=x onerror="alert(1)"> [x](javascript:alert(1))'
      const socket = renderApp()
      openDashboard()
      reply(socket, {
        ...DATA,
        alerts: { ...DATA.alerts, by_rule: [{ rule_id: '1', description: hostile, level: 5, count: 1 }], by_agent: [{ agent: hostile, count: 1 }] },
        vulnerabilities: { ...DATA.vulnerabilities, top: [{ ...DATA.vulnerabilities.top[0], package: hostile, agent: hostile }] },
        errors: { alerts: hostile },
      })
      expect(win().querySelector('img')).toBeNull()
      expect(win().querySelector('a')).toBeNull()
      expect(win().textContent).toContain('<img src=x')
    })

    it('ignores a malformed snapshot instead of breaking', () => {
      const socket = renderApp()
      openDashboard()
      reply(socket, { hosts: 'nope' })
      expect(within(win()).getByText('Loading dashboard…')).toBeInTheDocument()
    })
  })
})

describe('Language toggle', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('defaults to English and switches every translated label to Spanish on click', () => {
    renderApp()
    expect(screen.getByRole('button', { name: 'Dashboard' })).toBeInTheDocument()
    expect(screen.getByText('Response Center')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Human approval' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Switch to Spanish' }))
    expect(screen.getByRole('button', { name: 'Tablero' })).toBeInTheDocument()
    expect(screen.getByText('Centro de respuesta')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Aprobación humana' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Cambiar a inglés' })).toBeInTheDocument()
  })

  it('persists the chosen language across a reload', () => {
    renderApp()
    fireEvent.click(screen.getByRole('button', { name: 'Switch to Spanish' }))
    expect(localStorage.getItem('blueflow:lang')).toBe('es')
    cleanup()
    renderApp()
    expect(screen.getByText('Centro de respuesta')).toBeInTheDocument()
  })

  it('falls back to English when localStorage holds anything else', () => {
    localStorage.setItem('blueflow:lang', 'fr')
    renderApp()
    expect(screen.getByText('Response Center')).toBeInTheDocument()
  })
})
