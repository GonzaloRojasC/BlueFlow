import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import App from './App'

describe('App skeleton', () => {
  it('shows the product name', () => {
    render(<App />)
    expect(screen.getByRole('heading', { name: 'BlueFlow' })).toBeInTheDocument()
  })

  it('lists the eight incident-response phases in order', () => {
    render(<App />)
    const phases = screen.getAllByRole('listitem').map((item) => item.textContent)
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
})
