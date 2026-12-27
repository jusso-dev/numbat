import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AuditEntry } from '../lib/types'
import { AuditPage } from './AuditPage'

afterEach(() => vi.unstubAllGlobals())

const entry = (seq: number, over: Partial<AuditEntry> = {}): AuditEntry => ({
  seq, id: String(seq), timestamp: '2026-12-26T03:04:05Z', actor_id: 'a', actor_email: 'claire@example.gov.au', actor_role: 'admin', action: 'heal.job.approved',
  resource_type: 'heal_job', resource_id: 'j', outcome: 'success', prev_hash: 'p'.repeat(64), entry_hash: 'e'.repeat(64), said: `Did thing ${seq}`, by: 'claire@example.gov.au', problem: false, ...over,
})

function show(entries: AuditEntry[], total = entries.length, verification = {}) {
  const asked: URLSearchParams[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost')
      if (url.pathname.endsWith('/verify')) {
        return Promise.resolve(new Response(JSON.stringify({ valid: true, checked_entries: total, latest_seq: total, latest_hash: 'h', sealed_to: 0, ...verification }), { status: 200 }))
      }
      asked.push(url.searchParams)
      const offset = Number(url.searchParams.get('offset'))
      return Promise.resolve(new Response(JSON.stringify({ entries: entries.slice(offset, offset + Number(url.searchParams.get('limit'))), total }), { status: 200 }))
    }),
  )
  render(<AuditPage />)
  return asked
}

describe('Audit log', () => {
  it('says what happened in words, and marks what was refused', async () => {
    show([entry(2, { said: 'Tried to approve their own request', outcome: 'denied', problem: true }), entry(1, { by: 'The agent on SYD-01', actor_role: 'agent', details: { exit_code: 0, ok: true, nothing: null } })])
    const [refused, agent] = await screen.findAllByTestId('audit-entry')
    expect(refused).toHaveTextContent('Tried to approve their own requestRefused')
    expect(agent).toHaveTextContent('The agent on SYD-01')
    expect(agent).not.toHaveTextContent('Refused')
    fireEvent.click(within(agent).getByRole('button', { name: /show details of entry 1$/ }))
    expect(screen.getByText('Exit code').nextSibling).toHaveTextContent('0')
    expect(screen.getByText('Ok').nextSibling).toHaveTextContent('Yes')
    expect(screen.queryByText('Nothing')).not.toBeInTheDocument()
    expect(screen.getByText(/heal\.job\.approved on heal_job j, outcome success/)).toBeInTheDocument()
  })

  it('reaches entries older than the first page', async () => {
    const asked = show(Array.from({ length: 60 }, (_, i) => entry(60 - i)))
    expect(await screen.findAllByTestId('audit-entry')).toHaveLength(50)
    fireEvent.click(screen.getByRole('button', { name: 'Show older entries' }))
    await waitFor(() => expect(screen.getAllByTestId('audit-entry')).toHaveLength(60))
    expect(asked[asked.length - 1].get('offset')).toBe('50')
    expect(screen.queryByRole('button', { name: 'Show older entries' })).not.toBeInTheDocument()
  })

  it('downloads exactly what is on the screen, by whole days where the reader is', async () => {
    const asked = show([entry(1)])
    await screen.findByTestId('audit-entry')
    expect(screen.getByRole('link', { name: 'Spreadsheet (CSV)' })).toHaveAttribute('href', '/api/v1/audit/export?format=csv')
    fireEvent.change(screen.getByLabelText('About'), { target: { value: 'fixes' } })
    fireEvent.click(screen.getByLabelText('Only what failed or was refused'))
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-12-24' } })
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-12-24' } })
    await waitFor(() => expect(asked[asked.length - 1].get('to')).toBe(new Date('2026-12-25T00:00:00').toISOString()))
    const link = new URL(screen.getByRole('link', { name: /Microsoft Sentinel/ }).getAttribute('href') ?? '', 'http://localhost')
    expect(Object.fromEntries(link.searchParams)).toEqual({
      kind: 'fixes', problems: 'true', from: new Date('2026-12-24T00:00:00').toISOString(), to: new Date('2026-12-25T00:00:00').toISOString(), format: 'cef',
    })
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await waitFor(() => expect(screen.getByRole('link', { name: 'Spreadsheet (CSV)' })).toBeInTheDocument())
  })

  it('makes it plain when the log was altered', async () => {
    show([entry(1)], 1, { valid: false, failure_reason: 'entry 5 was changed' })
    const box = await screen.findByRole('region', { name: 'Integrity' })
    expect(box).toHaveTextContent('The audit log was altered')
    expect(box).toHaveTextContent('Entry 5 was changed. Keep a copy of the database')
  })
})
