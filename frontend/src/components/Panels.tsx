import { useState } from 'react'
import { PHASES, type PhaseId } from '../phases'
import { clip, describe } from '../flow/describe'
import type { BlueFlowEvent } from '../flow/events'
import type { PendingApproval, RunState } from '../flow/state'
import type { ConnectionStatus } from '../flow/useEventStream'

export function PhaseLane({ active }: { active: PhaseId | null }) {
  return (
    <ol className="phase-lane" aria-label="Phases">
      {PHASES.map((phase) => (
        <li
          key={phase.id}
          className={phase.id === active ? 'phase phase--active' : 'phase'}
          aria-current={phase.id === active ? 'step' : undefined}
        >
          {phase.label}
        </li>
      ))}
    </ol>
  )
}

interface RunControlsProps {
  status: ConnectionStatus
  run: RunState | null
  lastError: string | null
  onRun: (sinceMinutes: number) => void
}

export function RunControls({ status, run, lastError, onRun }: RunControlsProps) {
  const [since, setSince] = useState(30)
  const busy = run?.status === 'running'
  const valid = Number.isInteger(since) && since >= 1 && since <= 1440
  return (
    <div className="run-controls">
      <span className={`connection connection--${status}`}>{status === 'open' ? 'connected' : status}</span>
      <label>
        Alerts from the last{' '}
        <input
          type="number"
          min={1}
          max={1440}
          value={since}
          onChange={(e) => setSince(Number(e.target.value))}
          aria-label="Minutes of alerts"
        />{' '}
        min
      </label>
      <button type="button" disabled={status !== 'open' || busy || !valid} onClick={() => onRun(since)}>
        {busy ? 'Running…' : 'Run'}
      </button>
      {run && run.status !== 'running' && (
        <span className="run-summary">
          last run {run.status}
          {run.status === 'finished' ? `: ${run.incidents} incident(s), $${run.costUsd.toFixed(3)}` : ''}
        </span>
      )}
      {lastError && (
        <span className="run-error" role="alert">
          {clip(lastError, 200)}
        </span>
      )}
    </div>
  )
}

interface ApprovalPanelProps {
  approvals: PendingApproval[]
  onAnswer: (requestId: string, approved: boolean) => void
}

export function ApprovalPanel({ approvals, onAnswer }: ApprovalPanelProps) {
  return (
    <section className="panel approvals" aria-label="Pending approvals">
      <h2>Human approval</h2>
      {approvals.length === 0 ? (
        <p className="panel__empty">Nothing waiting for a decision.</p>
      ) : (
        approvals.map((a) => (
          <article key={a.requestId} className="approval">
            <header>
              <strong>
                {a.action.action} {a.action.target}
              </strong>{' '}
              for {a.action.ttl_minutes} min
            </header>
            <p className="approval__incident">{clip(a.incident, 160)}</p>
            <p className="approval__why">Agent: {clip(a.action.justification, 300)}</p>
            <p className="approval__policy">Policy: {a.reasons.map((r) => clip(r, 160)).join('; ')}</p>
            <div className="approval__buttons">
              <button type="button" className="approve" onClick={() => onAnswer(a.requestId, true)}>
                Approve
              </button>
              <button type="button" className="deny" onClick={() => onAnswer(a.requestId, false)}>
                Deny
              </button>
            </div>
          </article>
        ))
      )}
    </section>
  )
}

export function EventLog({ events }: { events: BlueFlowEvent[] }) {
  const recent = events.slice(-80).reverse()
  return (
    <section className="panel event-log" aria-label="Event log">
      <h2>Events</h2>
      <ul>
        {recent.map((e) => (
          <li key={e.seq} className={`event event--${e.kind}`}>
            <span className="event__seq">#{e.seq}</span> {describe(e)}
          </li>
        ))}
      </ul>
    </section>
  )
}
