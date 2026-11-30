import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { buildUrl } from './api/client'
import type { Proposal } from './api/types'
import { ConfirmDialog } from './components/ConfirmDialog'
import { label, targetOf } from './format'

describe('buildUrl', () => {
  it('repeats list values and skips empty ones', () => {
    expect(buildUrl('/incidents', { status: ['new', 'resolved'], user: '', sort: 'severity' })).toBe(
      '/api/incidents?status=new&status=resolved&sort=severity',
    )
  })

  it('encodes values', () => {
    expect(buildUrl('/incidents', { user: 'a&b=c' })).toBe('/api/incidents?user=a%26b%3Dc')
  })
})

describe('format', () => {
  it('labels enum values', () => {
    expect(label('false_positive')).toBe('False positive')
  })

  it('finds the target of an action', () => {
    const p = { action: 'block_ip', params: { ip: '203.0.113.9' } } as unknown as Proposal
    expect(targetOf(p)).toBe('203.0.113.9')
  })
})

describe('ConfirmDialog', () => {
  it('needs the exact target typed before it confirms', () => {
    const onConfirm = vi.fn()
    render(
      <ConfirmDialog title="Approve" confirmLabel="Approve" typeToConfirm="deploy" onConfirm={onConfirm} onCancel={vi.fn()}>
        <p>End all sessions</p>
      </ConfirmDialog>,
    )
    const button = screen.getByRole('button', { name: 'Approve' })
    expect(button).toBeDisabled()
    fireEvent.change(screen.getByLabelText(/Type/), { target: { value: 'deplo' } })
    expect(button).toBeDisabled()
    fireEvent.change(screen.getByLabelText(/Type/), { target: { value: 'deploy' } })
    expect(button).toBeEnabled()
    fireEvent.click(button)
    expect(onConfirm).toHaveBeenCalledWith('')
  })

  it('shows log content as text, never as markup', () => {
    const evil = '<img src=x onerror=alert(1)>'
    render(
      <ConfirmDialog title="Reject" confirmLabel="Reject" onConfirm={vi.fn()} onCancel={vi.fn()}>
        <p>{evil}</p>
      </ConfirmDialog>,
    )
    expect(screen.getByText(evil)).toBeInTheDocument()
    expect(document.querySelector('img')).toBeNull()
  })
})
