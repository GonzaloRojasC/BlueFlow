import { useLayoutEffect, useRef, useState } from 'react'
import { type Entry, springIn, springOut } from '../motion'

/**
 * Keeps a panel mounted while its exit animation plays. Opening mounts at once and springs in
 * (focus moves to the panel); closing springs out, unmounts and gives focus back to the opener.
 */
export function usePresence(open: boolean, entry: Entry) {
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
      springIn(el, entry, backdrop.current)
      el.focus({ preventScroll: true })
      return
    }
    springOut(el, entry, backdrop.current, () => {
      setMounted(false)
      if (opener.current instanceof HTMLElement) opener.current.focus({ preventScroll: true })
    })
  }, [open, entry])

  return { present: open || mounted, panel, backdrop }
}
