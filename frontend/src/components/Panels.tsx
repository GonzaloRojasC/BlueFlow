import { useState } from 'react'
import { clip, describe } from '../flow/describe'
import type { BlueFlowEvent } from '../flow/events'
import type { PendingApproval, RunState, ToolState } from '../flow/state'
import type { ConnectionStatus } from '../flow/useEventStream'
import { useI18n } from '../i18n/useI18n'
import { PHASES, phaseLabel, type PhaseId } from '../phases'
import { DEFAULT_MODEL, type ModelName } from '../models'
import { GlyphIcon } from './icons'
import { ModelNote, ModelSelect } from './ModelSelect'

const TICKS = 120
/** Distance of the phase bubbles from the ring's centre, as a share of its size. */
const ORBIT = 34

const STATUS_KEYS = { idle: 'status.idle', running: 'status.running', finished: 'status.finished', failed: 'status.failed' } as const

function runStatusKey(run: RunState | null): keyof typeof STATUS_KEYS {
  return run ? (run.status as keyof typeof STATUS_KEYS) : 'idle'
}

/** Radial view of the eight phases: a tick ring fills up to the phase in progress. */
export function PhaseLane({ active, run }: { active: PhaseId | null; run: RunState | null }) {
  const { t } = useI18n()
  const index = active ? PHASES.findIndex((p) => p.id === active) : -1
  const reached = (index + 1) / PHASES.length
  const current = index >= 0 ? PHASES[index] : null
  const statusKey = runStatusKey(run)
  return (
    <section className="card ring-card">
      <header className="card__header">
        <h2>
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name="pulse" size={16} />
          </span>
          {t('ring.title')}
        </h2>
        <span className={`chip chip--${run ? run.status : 'idle'}`}>{t(STATUS_KEYS[statusKey])}</span>
      </header>
      <div className="ring">
        <svg className="ring__ticks" viewBox="0 0 200 200" aria-hidden="true">
          <defs>
            {/* User-space units: a tick is a straight line, whose bounding box has no area. */}
            <linearGradient id="bf-tick" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="200" y2="200">
              <stop offset="0" stopColor="#34e3c0" />
              <stop offset="1" stopColor="#1aa8d6" />
            </linearGradient>
          </defs>
          {Array.from({ length: TICKS }, (_, i) => (
            <line
              key={i}
              x1="100"
              y1="3"
              x2="100"
              y2={i % 5 === 0 ? 12 : 9}
              transform={`rotate(${(i * 360) / TICKS} 100 100)`}
              className={i / TICKS < reached ? 'tick tick--on' : 'tick'}
            />
          ))}
        </svg>
        <div className="ring__center">
          <span className="ring__value">
            {current ? String(current.number).padStart(2, '0') : '00'}
            <small>/08</small>
          </span>
          <span className="ring__caption">{current ? t(`phase.${current.id}`) : t('ring.waiting')}</span>
        </div>
        <ol className="ring__phases" aria-label="Phases">
          {PHASES.map((phase, i) => {
            const angle = (i / PHASES.length) * 2 * Math.PI - Math.PI / 2
            const state = i === index ? 'phase--active' : i < index ? 'phase--done' : ''
            return (
              <li
                key={phase.id}
                className={`phase ${state}`}
                style={{ left: `${50 + ORBIT * Math.cos(angle)}%`, top: `${50 + ORBIT * Math.sin(angle)}%` }}
                aria-current={phase.id === active ? 'step' : undefined}
              >
                {phaseLabel(phase.id, phase.number, t)}
              </li>
            )
          })}
        </ol>
      </div>
    </section>
  )
}

interface StatStripProps {
  run: RunState | null
  tools: Record<string, ToolState>
  approvals: number
}

export function StatStrip({ run, tools, approvals }: StatStripProps) {
  const { t } = useI18n()
  const calls = Object.values(tools).reduce((sum, tool) => sum + tool.calls, 0)
  const errors = Object.values(tools).reduce((sum, tool) => sum + tool.errors, 0)
  const stats = [
    { icon: 'incident', label: t('stat.incidents.label'), value: String(run?.incidents ?? 0), note: t('stat.incidents.note') },
    { icon: 'cost', label: t('stat.cost.label'), value: `$${(run?.costUsd ?? 0).toFixed(3)}`, note: t('stat.cost.note') },
    { icon: 'tool', label: t('stat.tools.label'), value: String(calls), note: errors ? t('stat.tools.failed', { n: errors }) : t('stat.tools.noFailures') },
    { icon: 'approvalWait', label: t('stat.approvals.label'), value: String(approvals), note: t('stat.approvals.note') },
  ] as const
  return (
    <div className="stats">
      {stats.map((s) => (
        <div key={s.label} className="card stat">
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name={s.icon} size={16} />
          </span>
          <span className="stat__label">{s.label}</span>
          <span className="stat__value">{s.value}</span>
          <span className="stat__note">{s.note}</span>
        </div>
      ))}
    </div>
  )
}

interface RunControlsProps {
  status: ConnectionStatus
  run: RunState | null
  lastError: string | null
  onRun: (sinceMinutes: number, model: ModelName) => void
}

export function RunControls({ status, run, lastError, onRun }: RunControlsProps) {
  const { t } = useI18n()
  const [since, setSince] = useState(30)
  const [model, setModel] = useState<ModelName>(DEFAULT_MODEL)
  const busy = run?.status === 'running'
  const valid = Number.isInteger(since) && since >= 1 && since <= 1440
  return (
    <div className="run-controls">
      <span className={`connection connection--${status}`}>
        <span className="connection__dot" aria-hidden="true" />
        {status === 'open' ? t('run.connected') : status}
      </span>
      <div className="run-box">
        <label>
          {t('run.minutesPrefix')}{' '}
          <input
            type="number"
            min={1}
            max={1440}
            value={since}
            onChange={(e) => setSince(Number(e.target.value))}
            aria-label="Minutes of alerts"
          />{' '}
          {t('run.minutesSuffix')}
        </label>
        <ModelSelect label={t('run.agentsModelLabel')} value={model} onChange={setModel} />
        <button
          type="button"
          className="btn-primary"
          disabled={status !== 'open' || busy || !valid}
          onClick={() => onRun(since, model)}
        >
          {busy ? t('run.running') : t('run.run')}
        </button>
      </div>
      <ModelNote model={model} />
      {run && run.status !== 'running' && (
        <span className="run-summary">
          {t('run.lastRun', { status: t(STATUS_KEYS[runStatusKey(run)]) })}
          {run.model ? ` (${run.model})` : ''}
          {run.status === 'finished' ? `: ${t('run.incidents', { n: run.incidents, cost: run.costUsd.toFixed(3) })}` : ''}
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
  /** Opens the read-only chat with this request referenced; it never decides anything. */
  onExplain: (requestId: string) => void
}

export function ApprovalPanel({ approvals, onAnswer, onExplain }: ApprovalPanelProps) {
  const { t } = useI18n()
  return (
    <section className="card approvals" aria-label="Pending approvals">
      <header className="card__header">
        <h2>
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name="approvalWait" size={16} />
          </span>
          {t('approval.title')}
        </h2>
        {approvals.length > 0 && <span className="chip chip--running">{t('approval.waiting', { n: approvals.length })}</span>}
      </header>
      {approvals.length === 0 ? (
        <p className="card__empty">{t('approval.none')}</p>
      ) : (
        approvals.map((a) => (
          <article
            key={a.requestId}
            className="approval"
            onClick={(event) => {
              // The decision buttons have their own handlers; only the card body explains.
              if (!(event.target as HTMLElement).closest('button')) onExplain(a.requestId)
            }}
          >
            <header>
              <strong>
                {a.action.action} {a.action.target}
              </strong>{' '}
              {t('approval.forMin', { n: a.action.ttl_minutes })}
            </header>
            <p className="approval__incident">{clip(a.incident, 160)}</p>
            <p className="approval__why">
              {t('approval.agentPrefix')} {clip(a.action.justification, 300)}
            </p>
            <p className="approval__policy">
              {t('approval.policyPrefix')} {a.reasons.map((r) => clip(r, 160)).join('; ')}
            </p>
            <div className="approval__buttons">
              <button type="button" className="btn-primary" onClick={() => onAnswer(a.requestId, true)}>
                {t('approval.approve')}
              </button>
              <button type="button" className="btn-danger" onClick={() => onAnswer(a.requestId, false)}>
                {t('approval.deny')}
              </button>
              <button type="button" className="btn-ghost" onClick={() => onExplain(a.requestId)}>
                {t('approval.explain')}
              </button>
            </div>
          </article>
        ))
      )}
    </section>
  )
}

export function EventLog({ events }: { events: BlueFlowEvent[] }) {
  const { t, lang } = useI18n()
  const recent = events.slice(-80).reverse()
  return (
    <section className="card event-log" aria-label="Event log">
      <header className="card__header">
        <h2>
          <span className="card__icon" aria-hidden="true">
            <GlyphIcon name="pulse" size={16} />
          </span>
          {t('event.title')}
        </h2>
        <span className="card__meta">{t('event.latest', { n: Math.min(events.length, 80) })}</span>
      </header>
      <ul>
        {recent.map((e) => (
          <li key={e.seq} className={`event event--${e.kind}`}>
            <span className="event__seq">#{e.seq}</span>
            <span className="event__kind">{e.kind.replace(/_/g, ' ')}</span>
            <span className="event__text">{describe(e, lang)}</span>
          </li>
        ))}
      </ul>
    </section>
  )
}
