import { type ReactNode, useLayoutEffect, useRef, useState } from 'react'
import { type Entry, springIn, springOut } from '../motion'

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

interface SheetProps {
  open: boolean
  onClose: () => void
  /** Accessible name of the dialog. */
  label: string
  /** Where the panel sits: a side peek, a small centred card or a large window. */
  variant: 'side' | 'center' | 'window'
  className?: string
  children: ReactNode
}

const ENTRY: Record<SheetProps['variant'], Entry> = { side: 'side', center: 'center', window: 'window' }

/**
 * Modal panel over the current view (report note, dashboard). It stays mounted while its exit
 * animation plays, closes with Escape or a click outside, keeps Tab inside and gives focus back.
 */
export function Sheet({ open, onClose, label, variant, className, children }: SheetProps) {
  const [mounted, setMounted] = useState(open)
  const panel = useRef<HTMLDivElement>(null)
  const backdrop = useRef<HTMLDivElement>(null)
  const opener = useRef<Element | null>(null)

  // Opening mounts at once; the exit animation (below) is what unmounts again.
  if (open && !mounted) setMounted(true)

  useLayoutEffect(() => {
    const el = panel.current
    if (!el) return
    if (open) {
      opener.current = document.activeElement
      springIn(el, ENTRY[variant], backdrop.current)
      el.focus({ preventScroll: true })
      return
    }
    springOut(el, ENTRY[variant], backdrop.current, () => {
      setMounted(false)
      if (opener.current instanceof HTMLElement) opener.current.focus({ preventScroll: true })
    })
  }, [open, variant])

  if (!open && !mounted) return null

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key === 'Escape') {
      event.stopPropagation()
      onClose()
      return
    }
    if (event.key !== 'Tab' || !panel.current) return
    const items = Array.from(panel.current.querySelectorAll<HTMLElement>(FOCUSABLE))
    if (items.length === 0) {
      event.preventDefault()
      return
    }
    const first = items[0]
    const last = items[items.length - 1]
    if (event.shiftKey && (document.activeElement === first || document.activeElement === panel.current)) {
      event.preventDefault()
      last.focus()
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault()
      first.focus()
    }
  }

  return (
    <div className={`sheet sheet--${variant}`}>
      <div ref={backdrop} className="sheet__backdrop" onClick={onClose} aria-hidden="true" />
      <div
        ref={panel}
        className={className ? `sheet__panel ${className}` : 'sheet__panel'}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        tabIndex={-1}
        onKeyDown={onKeyDown}
      >
        {children}
      </div>
    </div>
  )
}
