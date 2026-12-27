import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { EssentialsAction, EssentialsRating, EssentialsView } from '../lib/types'
import { Essentials, ratingFrom } from './Essentials'

const action: EssentialsAction = {
  id: 'IT.PRO-06.2',
  text: 'Apply security patches in time.',
  domains: ['user-devices'],
  references: [{ framework: 'Essential Eight', controls: ['ISM-1694', 'ISM-1876', 'ISM-1902'] }],
  not_effective: [{ id: 'NE-1', text: 'No timeframes exist.' }],
  partially_effective: [{ id: 'PE-1', text: 'Timeframes are missed.' }],
  fully_effective: [
    { id: 'FE-1', text: 'Timeframes are met.' },
    { id: 'FE-2', text: 'Coverage is measured.' },
  ],
}

function view(rating: EssentialsRating = 'not_assessed', extra = {}): EssentialsView {
  return {
    framework: {
      name: 'ASD Essentials for enterprise IT',
      version: '2026.10.15',
      source: 'https://www.cyber.gov.au/essentials/essentials-for-enterprise-it',
      domains: [{ id: 'user-devices', name: 'User devices', description: 'Laptops and desktops.' }],
      principles: [{ id: 'PRO-06', name: 'Vulnerability management', function: 'Protect', text: 'Known flaws are fixed.', actions: [action] }],
    },
    assessment: {
      domains: [
        {
          id: 'user-devices',
          name: 'User devices',
          phase: 3,
          fully_effective: 0,
          partially_effective: rating === 'partially_effective' ? 1 : 0,
          not_effective: 0,
          not_assessed: rating === 'not_assessed' ? 1 : 0,
          percent: rating === 'partially_effective' ? 50 : undefined,
          principles: [{ id: 'PRO-06', name: 'Vulnerability management', rating, actions: [{ id: action.id, rating, ...extra }] }],
        },
      ],
    },
    evidence: {
      'ISM-1876': { statement: 'Critical flaws are patched within 48 hours.', status: 'pass', evidence: 'All 4 are on time.' },
      'ISM-1694': { statement: 'Other flaws are patched within two weeks.', status: 'fail', evidence: '2 of 4 are late.' },
    },
    domains: { 'user-devices': { endpoints: [{ id: 'd1', hostname: 'PC-01' }], findings: { 'IT.PRO-06.2': [{ status: 'fail', evidence: '3 known flaws on PC-01.' }] } } },
    unplaced: [{ id: 'd2', hostname: 'SRV-01' }],
  }
}

const reply = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }))

beforeEach(() => {
  vi.stubGlobal('scrollTo', vi.fn())
  window.history.replaceState(null, '', '/compliance?tab=essentials')
})
afterEach(() => vi.unstubAllGlobals())

describe('ratingFrom', () => {
  it("follows ASD's rule", () => {
    expect(ratingFrom(action, [])).toBeNull()
    expect(ratingFrom(action, ['FE-1', 'FE-2'])).toBe('fully_effective')
    expect(ratingFrom(action, ['FE-1'])).toBe('partially_effective')
    expect(ratingFrom(action, ['FE-1', 'FE-2', 'PE-1'])).toBe('partially_effective')
    expect(ratingFrom(action, ['FE-1', 'FE-2', 'NE-1'])).toBe('not_effective')
  })
})

describe('Essentials', () => {
  it('rates an action from the statements that are true', async () => {
    const fetch = vi.fn((_url: string, init?: RequestInit) => reply(init?.method === 'POST' ? view('partially_effective') : view()))
    vi.stubGlobal('fetch', fetch)
    render(<Essentials canRate download={null} />)

    const row = (await screen.findByRole('button', { name: 'User devices' })).closest('tr')!
    expect(row).toHaveTextContent('Not started')
    expect(screen.getByRole('button', { name: 'SRV-01' })).toBeInTheDocument()
    fireEvent.click(within(row).getByRole('button'))
    expect(await screen.findByRole('heading', { name: 'User devices: not started' })).toBeInTheDocument()

    // What is not met comes first.
    expect(screen.getByText('Across the organisation, Numbat has evidence on 2 related controls, 1 of them not fully met')).toBeInTheDocument()
    expect(screen.getByText('2 of 4 are late.').compareDocumentPosition(screen.getByText('All 4 are on time.'))).toBe(Node.DOCUMENT_POSITION_FOLLOWING)

    fireEvent.click(screen.getByRole('button', { name: 'Rate this action: IT.PRO-06.2' }))
    const save = screen.getByRole('button', { name: 'Save rating' })
    fireEvent.click(screen.getByLabelText(/Timeframes are missed/))
    expect(screen.getByLabelText('Rating')).toHaveValue('partially_effective')
    expect(save).toBeDisabled()
    fireEvent.change(screen.getByLabelText('How you know'), { target: { value: 'Two laptops were late in November.' } })

    // A different decision is allowed, and has to be explained.
    fireEvent.change(screen.getByLabelText('Rating'), { target: { value: 'fully_effective' } })
    expect(screen.getByText(/the statements above give partially effective/)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Rating'), { target: { value: 'partially_effective' } })
    fireEvent.click(save)

    expect(await screen.findByRole('heading', { name: 'User devices: 50% effective' })).toBeInTheDocument()
    const sent = JSON.parse(String(fetch.mock.calls.find(([, init]) => init?.method === 'POST')?.[1]?.body))
    expect(sent).toMatchObject({ action: 'IT.PRO-06.2', domain: 'user-devices', rating: 'partially_effective', statements: ['PE-1'], valid_days: 365 })
  })

  it('asks to check a rating that does not match the endpoints in the domain', async () => {
    window.history.replaceState(null, '', '/compliance?tab=essentials&domain=user-devices')
    const record = { rating: 'fully_effective', statements: ['FE-1', 'FE-2'], reason: 'Checked.', assessed_by: 'a@example.gov.au', created_at: '2026-11-01T00:00:00Z', expires_at: '2027-11-01T00:00:00Z' }
    vi.stubGlobal('fetch', vi.fn(() => reply(view('fully_effective', { record }))))
    render(<Essentials canRate={false} download={null} />)
    expect(await screen.findByText(/^Check this rating/)).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Found on the endpoints in this domain' })).toHaveTextContent('Problem3 known flaws on PC-01.')
    expect(screen.getByRole('button', { name: 'PC-01' })).toBeInTheDocument()
  })

  it('says when a rating is due for review, and offers nothing to people who only read', async () => {
    window.history.replaceState(null, '', '/compliance?tab=essentials&domain=user-devices')
    const record = { rating: 'fully_effective', statements: null, reason: 'Checked last year.', assessed_by: 'a@example.gov.au', created_at: '2025-11-01T00:00:00Z', expires_at: '2026-11-01T00:00:00Z' }
    vi.stubGlobal('fetch', vi.fn(() => reply(view('not_assessed', { record, lapsed: true }))))
    render(<Essentials canRate={false} download={null} />)
    await waitFor(() => expect(screen.getByText(/Rated fully effective, but the review is overdue/)).toBeInTheDocument())
    expect(screen.queryByRole('button', { name: /Rate/ })).toBeNull()
  })
})
