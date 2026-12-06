import { act, fireEvent, render, screen } from '@testing-library/react'
import gsap from 'gsap'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CLOSE_SECONDS, OPEN_SECONDS, SPRING_IN, prefersReducedMotion, springIn, springOut } from '../motion'
import { Sheet } from './Sheet'

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function stubMotion(reduce: boolean) {
  vi.stubGlobal('matchMedia', (query: string) => ({ matches: query.includes('reduce') ? reduce : false }))
}

function Harness({ open, onClose = () => {} }: { open: boolean; onClose?: () => void }) {
  return (
    <>
      <button type="button">opener</button>
      <Sheet open={open} onClose={onClose} label="A note" variant="side">
        <button type="button">first</button>
        <button type="button">last</button>
      </Sheet>
    </>
  )
}

describe('motion', () => {
  it('treats a browser that cannot report the preference as reduced motion', () => {
    expect(prefersReducedMotion()).toBe(true)
  })

  it('reads the reduce setting', () => {
    stubMotion(true)
    expect(prefersReducedMotion()).toBe(true)
    stubMotion(false)
    expect(prefersReducedMotion()).toBe(false)
  })

  it('animates nothing when motion is reduced, and finishes the exit at once', () => {
    stubMotion(true)
    const fromTo = vi.spyOn(gsap, 'fromTo')
    const to = vi.spyOn(gsap, 'to')
    const el = document.createElement('div')
    springIn(el, 'window')
    const done = vi.fn()
    springOut(el, 'window', null, done)
    expect(fromTo).not.toHaveBeenCalled()
    expect(to).not.toHaveBeenCalled()
    expect(done).toHaveBeenCalledOnce()
  })

  it('opens with a spring that overshoots and closes faster than it opened', () => {
    stubMotion(false)
    const fromTo = vi.spyOn(gsap, 'fromTo').mockReturnValue({} as gsap.core.Tween)
    const to = vi.spyOn(gsap, 'to').mockReturnValue({} as gsap.core.Tween)
    const el = document.createElement('div')
    springIn(el, 'center')
    expect(fromTo.mock.calls[0][2]).toMatchObject({ ease: SPRING_IN, duration: OPEN_SECONDS, scale: 1, opacity: 1 })
    expect(SPRING_IN).toMatch(/^back\.out/)
    const done = vi.fn()
    springOut(el, 'center', null, done)
    const closing = to.mock.calls[0][1] as gsap.TweenVars
    expect(closing.duration).toBe(CLOSE_SECONDS)
    expect(CLOSE_SECONDS).toBeLessThan(OPEN_SECONDS)
    expect(done).not.toHaveBeenCalled()
    closing.onComplete?.()
    expect(done).toHaveBeenCalledOnce()
  })
})

describe('Sheet', () => {
  it('renders nothing while closed and a labelled modal dialog while open', () => {
    const { rerender } = render(<Harness open={false} />)
    expect(screen.queryByRole('dialog')).toBeNull()
    rerender(<Harness open />)
    const dialog = screen.getByRole('dialog', { name: 'A note' })
    expect(dialog).toHaveAttribute('aria-modal', 'true')
  })

  it('closes on Escape and on a click outside, not on a click inside', () => {
    const onClose = vi.fn()
    const { container } = render(<Harness open onClose={onClose} />)
    fireEvent.click(screen.getByRole('button', { name: 'first' }))
    expect(onClose).not.toHaveBeenCalled()
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
    fireEvent.click(container.querySelector('.sheet__backdrop')!)
    expect(onClose).toHaveBeenCalledTimes(2)
  })

  it('moves focus into the dialog and gives it back to the opener', () => {
    const { rerender } = render(<Harness open={false} />)
    const opener = screen.getByRole('button', { name: 'opener' })
    opener.focus()
    rerender(<Harness open />)
    expect(screen.getByRole('dialog')).toHaveFocus()
    rerender(<Harness open={false} />)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(opener).toHaveFocus()
  })

  it('keeps Tab inside the dialog', () => {
    render(<Harness open />)
    const dialog = screen.getByRole('dialog')
    const last = screen.getByRole('button', { name: 'last' })
    last.focus()
    fireEvent.keyDown(dialog, { key: 'Tab' })
    expect(screen.getByRole('button', { name: 'first' })).toHaveFocus()
    fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true })
    expect(last).toHaveFocus()
  })

  it('stays mounted while its exit animation plays, then leaves', () => {
    stubMotion(false)
    vi.spyOn(gsap, 'fromTo').mockReturnValue({} as gsap.core.Tween)
    const to = vi.spyOn(gsap, 'to').mockReturnValue({} as gsap.core.Tween)
    const { rerender } = render(<Harness open />)
    rerender(<Harness open={false} />)
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    const closing = to.mock.calls.find(([, vars]) => (vars as gsap.TweenVars).onComplete)![1] as gsap.TweenVars
    act(() => closing.onComplete?.())
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})
