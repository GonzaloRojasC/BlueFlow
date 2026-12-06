/**
 * iOS-like motion (UI v2, S14): panels open with a short spring that settles with a hint of
 * overshoot, and leave faster than they came. GSAP animates only these panels; React Flow keeps
 * the positions of the graph nodes. With `prefers-reduced-motion` (or where the browser cannot
 * tell, as in the test DOM) nothing animates and panels appear and disappear at once.
 */
import gsap from 'gsap'

export type Entry = 'side' | 'center' | 'window' | 'corner'

export const OPEN_SECONDS = 0.55
export const CLOSE_SECONDS = 0.22
/** `back.out` overshoots slightly and settles, which reads as a lightly damped spring. */
export const SPRING_IN = 'back.out(1.25)'
export const SPRING_OUT = 'power2.in'

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

const FROM: Record<Entry, gsap.TweenVars> = {
  side: { xPercent: 8, opacity: 0, scale: 0.97, transformOrigin: '100% 50%' },
  center: { yPercent: 4, opacity: 0, scale: 0.93, transformOrigin: '50% 50%' },
  window: { yPercent: 6, opacity: 0, scale: 0.9, transformOrigin: '50% 60%' },
  corner: { yPercent: 6, opacity: 0, scale: 0.82, transformOrigin: '100% 100%' },
}

export function springIn(panel: HTMLElement, entry: Entry, backdrop?: HTMLElement | null): void {
  if (prefersReducedMotion()) return
  gsap.killTweensOf([panel, backdrop].filter(Boolean))
  gsap.fromTo(
    panel,
    FROM[entry],
    { xPercent: 0, yPercent: 0, opacity: 1, scale: 1, duration: OPEN_SECONDS, ease: SPRING_IN, clearProps: 'transform,opacity' },
  )
  if (backdrop) gsap.fromTo(backdrop, { opacity: 0 }, { opacity: 1, duration: OPEN_SECONDS / 2, ease: 'power1.out', clearProps: 'opacity' })
}

/** Runs `done` once the panel is gone from sight (at once when motion is reduced). */
export function springOut(panel: HTMLElement, entry: Entry, backdrop: HTMLElement | null | undefined, done: () => void): void {
  if (prefersReducedMotion()) {
    done()
    return
  }
  gsap.killTweensOf([panel, backdrop].filter(Boolean))
  const { opacity: _o, ...target } = FROM[entry]
  gsap.to(panel, { ...target, opacity: 0, duration: CLOSE_SECONDS, ease: SPRING_OUT, onComplete: done })
  if (backdrop) gsap.to(backdrop, { opacity: 0, duration: CLOSE_SECONDS, ease: 'power1.in' })
}
