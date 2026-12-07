import { useContext, useEffect, useRef, useState } from 'react'
import gsap from 'gsap'
import { type ActivityItem, agentLabel } from '../flow/activity'
import { useI18n } from '../i18n/useI18n'
import { Markdown } from '../markdown/Markdown'
import { prefersReducedMotion } from '../motion'
import { GlyphIcon } from './icons'
import { Sheet } from './Sheet'
import { ThinkingContext } from './thinkingContext'

interface ThoughtBubbleProps {
  agent: string
  label: string
  /** Latest line of the agent, already cut with "...". Plain text only. */
  text: string
}

/** Thought balloon above a running agent: one cut line; a click opens everything it did. */
export function ThoughtBubble({ agent, label, text }: ThoughtBubbleProps) {
  const { t } = useI18n()
  const open = useContext(ThinkingContext)
  const button = useRef<HTMLButtonElement>(null)

  // A small spring when the bubble appears; it only moves the bubble, never the node.
  useEffect(() => {
    const el = button.current
    if (!el || prefersReducedMotion()) return
    const tween = gsap.fromTo(
      el,
      { scale: 0.5, opacity: 0, transformOrigin: '20% 100%' },
      { scale: 1, opacity: 1, duration: 0.5, ease: 'back.out(1.6)', clearProps: 'transform,opacity' },
    )
    return () => {
      tween.kill()
    }
  }, [])

  return (
    <button
      ref={button}
      type="button"
      className="thought nopan nodrag"
      aria-label={t('thinking.bubbleAria', { label: label.toLowerCase() })}
      onClick={() => open(agent)}
    >
      <span className="thought__text">{text}</span>
      <span className="thought__tail thought__tail--big" aria-hidden="true" />
      <span className="thought__tail thought__tail--small" aria-hidden="true" />
    </button>
  )
}

function Step({ item }: { item: ActivityItem }) {
  const { t } = useI18n()
  if (item.kind === 'text') {
    return (
      <li className="step step--text">
        <Markdown text={item.text} headingBase={4} />
      </li>
    )
  }
  if (item.kind === 'tool') {
    return (
      <li className="step step--tool">
        <span className="step__label">{t('thinking.toolCall')}</span>
        <code className="step__name">{item.text}</code>
        {item.detail && <pre className="step__pre">{item.detail}</pre>}
      </li>
    )
  }
  return (
    <li className={item.isError ? 'step step--result step--error' : 'step step--result'}>
      <span className="step__label">{item.isError ? t('thinking.toolError') : t('thinking.toolResult')}</span>
      <pre className="step__pre">{item.text}</pre>
    </li>
  )
}

interface ThinkingSheetProps {
  agent: string | null
  items: ActivityItem[]
  running: boolean
  onClose: () => void
}

/** Everything one agent said and called in its current run, as the SDK reported it. */
export function ThinkingSheet({ agent, items, running, onClose }: ThinkingSheetProps) {
  const { t, lang } = useI18n()
  // Keep showing the agent while the sheet animates out.
  const [last, setLast] = useState<string | null>(agent)
  if (agent && agent !== last) setLast(agent)
  const shown = agent ?? last
  const label = shown ? agentLabel(shown, lang) ?? shown : t('thinking.defaultAgent')
  const page = useRef<HTMLDivElement>(null)
  const count = items.length
  useEffect(() => {
    const el = page.current
    if (el) el.scrollTop = el.scrollHeight
  }, [count, agent])

  return (
    <Sheet open={agent !== null} onClose={onClose} label={t('thinking.sheetLabel', { label })} variant="side" className="note">
      {shown && (
        <>
          <header className="note__bar">
            <span className={running ? 'chip chip--running' : 'chip'}>{running ? t('thinking.working') : t('thinking.idle')}</span>
            <button type="button" className="icon-button" aria-label={t('thinking.closeAria')} onClick={onClose}>
              <GlyphIcon name="close" size={16} />
            </button>
          </header>
          <div ref={page} className="note__page">
            <h2 className="note__title">{label}</h2>
            <p className="note__path">{t('thinking.subtitle')}</p>
            {items.length === 0 ? (
              <p className="card__empty">{t('thinking.nothingYet')}</p>
            ) : (
              <ol className="steps">
                {items.map((item) => (
                  <Step key={item.id} item={item} />
                ))}
              </ol>
            )}
          </div>
        </>
      )}
    </Sheet>
  )
}
