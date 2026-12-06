import { type KeyboardEvent, useEffect, useRef, useState } from 'react'
import type { ChatMessage } from '../flow/state'
import { Markdown } from '../markdown/Markdown'
import type { ModelName } from '../models'
import { GlyphIcon } from './icons'
import { ModelNote, ModelSelect } from './ModelSelect'
import { usePresence } from './usePresence'

/** Same cap the server enforces on a question. */
export const MAX_QUESTION = 1000

const STARTERS = ['Where are we now?', 'What did the agents find?', 'What does this app do?']

interface ChatDockProps {
  open: boolean
  onToggle: () => void
  onClose: () => void
  messages: ChatMessage[]
  /** An answer is still being written. */
  pending: boolean
  model: ModelName
  onModel: (model: ModelName) => void
  /** Returns false when the question could not be sent (no connection). */
  onSend: (message: string) => boolean
}

function Message({ message }: { message: ChatMessage }) {
  if (message.role === 'user') {
    return (
      <li className="chat-msg chat-msg--user">
        {message.approval && (
          <span className="chat-ref">
            Approval request: {message.approval.action} {message.approval.target}
          </span>
        )}
        <p className="chat-msg__text">{message.text}</p>
      </li>
    )
  }
  return (
    <li className="chat-msg chat-msg--assistant">
      {message.error ? (
        <p className="chat-msg__error" role="alert">
          {message.error}
        </p>
      ) : (
        <>
          <Markdown text={message.text} headingBase={4} className="chat-md" />
          <span className="chat-msg__meta">
            {message.model ? `${message.model} · ` : ''}${message.costUsd.toFixed(3)}
          </span>
        </>
      )}
    </li>
  )
}

/**
 * Read-only assistant: it explains the app, the run and the pending approvals. Nothing here can
 * approve, deny, run or revert anything; approvals stay the buttons in their own card.
 */
export function ChatDock({ open, onToggle, onClose, messages, pending, model, onModel, onSend }: ChatDockProps) {
  const { present, panel } = usePresence(open, 'corner')
  const [draft, setDraft] = useState('')
  const box = useRef<HTMLTextAreaElement>(null)
  const scroller = useRef<HTMLUListElement>(null)

  const count = messages.length
  useEffect(() => {
    if (open) box.current?.focus({ preventScroll: true })
  }, [open])
  useEffect(() => {
    const el = scroller.current
    if (el) el.scrollTop = el.scrollHeight
  }, [count, pending, present])

  const text = draft.trim()
  const submit = (message: string) => {
    if (!message || pending) return
    if (onSend(message)) setDraft('')
  }

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === 'Escape') {
      event.stopPropagation()
      onClose()
    }
  }

  return (
    <>
      <button
        type="button"
        className={open ? 'chat-launcher chat-launcher--open' : 'chat-launcher'}
        aria-expanded={open}
        onClick={onToggle}
      >
        <GlyphIcon name="chat" size={18} />
        Ask BlueFlow
      </button>
      {present && (
        <aside ref={panel} className="chat" aria-label="Assistant chat" tabIndex={-1} onKeyDown={onKeyDown}>
          <header className="chat__header">
            <h2>
              <span className="card__icon" aria-hidden="true">
                <GlyphIcon name="chat" size={16} />
              </span>
              Assistant
            </h2>
            <ModelSelect label="Model for the chat" value={model} onChange={onModel} />
            <button type="button" className="icon-button" aria-label="Close chat" onClick={onClose}>
              <GlyphIcon name="close" size={16} />
            </button>
          </header>
          <ModelNote model={model} />
          <ul ref={scroller} className="chat__messages" aria-live="polite">
            {messages.length === 0 && (
              <li className="chat__hint">
                <p>Ask about the app, the state of the run, the results so far or a pending approval. I only explain; decisions stay with you.</p>
                <div className="chat__starters">
                  {STARTERS.map((starter) => (
                    <button key={starter} type="button" className="chat-starter" disabled={pending} onClick={() => submit(starter)}>
                      {starter}
                    </button>
                  ))}
                </div>
              </li>
            )}
            {messages.map((m) => (
              <Message key={m.id} message={m} />
            ))}
            {pending && (
              <li className="chat-msg chat-msg--assistant chat-msg--pending">
                <span className="chat-dots" aria-hidden="true" />
                Thinking…
              </li>
            )}
          </ul>
          <form
            className="chat__form"
            onSubmit={(event) => {
              event.preventDefault()
              submit(text)
            }}
          >
            <textarea
              ref={box}
              aria-label="Your question"
              rows={2}
              maxLength={MAX_QUESTION}
              placeholder="Ask something…"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault()
                  submit(text)
                }
              }}
            />
            <button type="submit" className="btn-primary chat__send" disabled={!text || pending}>
              <GlyphIcon name="send" size={14} />
              Send
            </button>
          </form>
        </aside>
      )}
    </>
  )
}
