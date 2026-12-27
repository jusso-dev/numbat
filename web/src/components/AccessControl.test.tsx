import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { AccessControl } from './AccessControl'

const soon = new Date(Date.now() + 86400000 * 30).toISOString()
const session = (id: string, name: string) => ({
  id,
  email: `${id}@example.gov.au`,
  display_name: name,
  role: 'operator',
  ip_address: '192.0.2.7',
  user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36 Edg/143.0',
  created_at: new Date().toISOString(),
  last_seen_at: new Date(Date.now() - 20 * 60000).toISOString(),
  expires_at: soon,
})

let calls: { method: string; url: string; body?: string }[]
let tokens: Record<string, unknown>[]

beforeEach(() => {
  calls = []
  tokens = []
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      calls.push({ method, url, body: init?.body as string })
      let body: unknown = {}
      if (url.endsWith('/auth/sessions')) body = { sessions: [session('me', 'Claire Henderson'), session('them', 'Liam Callaghan')], current: 'me' }
      else if (url.endsWith('/auth/tokens') && method === 'POST') {
        const made = { id: 't1', name: 'Canberra', role: 'collector', created_by: 'claire', created_at: soon, expires_at: soon, revoked: false }
        tokens = [made]
        body = { token: made, secret: 'nbt_api_secret' }
      } else if (url.endsWith('/auth/tokens')) body = { tokens }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

describe('AccessControl', () => {
  it('shows who is signed in and signs someone else out', async () => {
    render(<AccessControl />)
    expect(await screen.findByText('Liam Callaghan')).toBeInTheDocument()
    expect(screen.getAllByText(/Edge on Windows, 192.0.2.7, last used 20 minutes ago/)).toHaveLength(2)
    expect(screen.queryByRole('button', { name: 'Sign out Claire Henderson' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Sign out Liam Callaghan' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url.includes('/auth/sessions/them'))).toBe(true))
  })

  it('creates a token and shows its secret once', async () => {
    render(<AccessControl />)
    fireEvent.click(await screen.findByRole('button', { name: 'Create token' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: ' Canberra ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }))
    expect(await screen.findByText('nbt_api_secret')).toBeInTheDocument()
    expect(JSON.parse(calls.find((c) => c.method === 'POST')?.body ?? '{}')).toEqual({ name: 'Canberra', role: 'collector', days: 90 })
    fireEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.queryByText('nbt_api_secret')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Revoke Canberra' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url.endsWith('/auth/tokens/t1'))).toBe(true))
  })
})
