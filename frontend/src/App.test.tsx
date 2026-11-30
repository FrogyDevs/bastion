import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { App } from './App.tsx'

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('App', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('shows the login form when there is no session', async () => {
    vi.stubGlobal('fetch', vi.fn(() =>
      Promise.resolve(reply(401, { error: { code: 'unauthenticated', message: 'please log in' } })),
    ))
    render(<App />)
    expect(await screen.findByRole('heading', { name: /Bastion/ })).toBeInTheDocument()
    expect(screen.getByLabelText('Authenticator code')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveAttribute('type', 'password')
  })
})
