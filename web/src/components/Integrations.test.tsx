import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PSAConfig, PSATicket } from '../lib/types'
import { AlertChannels } from './AlertChannels'
import { Ticketing } from './Ticketing'

let calls: { method: string; url: string; body: Record<string, unknown> }[]
let alerts: Record<string, unknown>
let refuse = ''

beforeEach(() => {
  calls = []
  refuse = ''
  alerts = { channels: [], events: [] }
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url: String(input), body: JSON.parse((init?.body as string) || '{}') })
      if (method === 'POST' && refuse) return Promise.resolve(new Response(JSON.stringify({ error: refuse }), { status: 400 }))
      const body = method === 'GET' ? alerts : { channel: { id: 'new' }, ticket: {}, events: [] }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
})
afterEach(() => vi.unstubAllGlobals())

const alert = (over: Record<string, unknown>) => ({
  id: 'e1',
  channel_id: 'c1',
  channel_name: 'SecOps',
  provider: 'teams',
  event_type: 'audit.chain_corrupted',
  severity: 'critical',
  title: 'The audit log was altered',
  summary: 'Entry 9 was changed',
  created_at: new Date().toISOString(),
  ...over,
})

describe('AlertChannels', () => {
  it('adds a channel and tests it straight away', async () => {
    render(<AlertChannels canManage />)
    expect(await screen.findByText(/Nobody is being told about problems yet/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Add channel' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'SecOps' } })
    fireEvent.change(screen.getByLabelText(/^Address/), { target: { value: 'https://example.test/hook' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add and send a test' }))
    await waitFor(() => expect(calls.filter((c) => c.method === 'POST')).toHaveLength(2))
    const [saved, tested] = calls.filter((c) => c.method === 'POST')
    expect(saved.body).toMatchObject({ endpoint_url: 'https://example.test/hook', event_types: ['*'] })
    expect(tested.body).toEqual({ channel_id: 'new' })
  })

  it('shows when an alert did not arrive, why, and lets an admin try again', async () => {
    alerts = {
      channels: [{ id: 'c1', provider: 'teams', name: 'SecOps', endpoint: 'https://x/...', event_types: ['*'], enabled: true }],
      events: [alert({ delivery_status: 'failed', delivery_error: 'the other system refused the credentials (HTTP 401)' })],
    }
    render(<AlertChannels canManage />)
    expect(await screen.findAllByText(/refused the credentials \(HTTP 401\)/)).toHaveLength(2)
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/alerts/events/e1/retry'))).toBe(true))
  })

  it('explains an address the server refuses, and hides changes from people who cannot make them', async () => {
    refuse = 'the address must start with https://'
    const { unmount } = render(<AlertChannels canManage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Add channel' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'x' } })
    fireEvent.change(screen.getByLabelText(/^Address/), { target: { value: 'http://example.test' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add and send a test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The address must start with https://.')
    unmount()
    render(<AlertChannels canManage={false} />)
    expect(screen.queryByRole('button', { name: 'Add channel' })).not.toBeInTheDocument()
  })
})

describe('Ticketing', () => {
  const config: PSAConfig = {
    id: 'p1', provider: 'servicenow', name: 'ITSM', endpoint: 'https://itsm/...', project_key: '', has_secret: true, enabled: true, auto_create_on_failure: true,
  }
  const ticket: PSATicket = {
    id: 't1', provider: 'servicenow', external_ref: '', heal_job_id: 'j', heal_task_id: 'k', device_id: 'd', title: 'Chrome failed on CBR-WS-01', summary: 's',
    status: 'open', created_at: new Date().toISOString(), delivery_status: 'waiting', delivery_error: 'could not connect: timeout', next_attempt_at: new Date().toISOString(),
  }

  it('sends the credentials once, and shows a number only when there is one', async () => {
    const onChanged = vi.fn(() => Promise.resolve())
    const { rerender } = render(<Ticketing configs={[config]} tickets={[ticket]} canManage onChanged={onChanged} />)
    expect(screen.getByText(/Not delivered yet: could not connect: timeout. Trying again/)).toBeInTheDocument()
    rerender(<Ticketing configs={[config]} tickets={[{ ...ticket, external_ref: 'INC0010023', delivery_status: 'delivered' }]} canManage onChanged={onChanged} />)
    expect(screen.getByText('INC0010023')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Add ticketing system' }))
    fireEvent.change(screen.getByLabelText('System'), { target: { value: 'jira' } })
    fireEvent.change(screen.getByLabelText('Address'), { target: { value: 'https://agency.atlassian.net' } })
    fireEvent.change(screen.getByLabelText('Project key'), { target: { value: 'SEC' } })
    fireEvent.change(screen.getByLabelText(/^Email address/), { target: { value: 'bot@agency.gov.au' } })
    fireEvent.change(screen.getByLabelText(/^API token/), { target: { value: 'token' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(onChanged).toHaveBeenCalled())
    expect(calls[0].body).toMatchObject({ provider: 'jira', name: 'Jira', project_key: 'SEC', user: 'bot@agency.gov.au', secret: 'token' })
    expect(screen.queryByLabelText(/^API token/)).not.toBeInTheDocument()
  })
})
