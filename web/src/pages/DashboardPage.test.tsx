import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { DashboardPayload } from '../lib/types'
import { DashboardPage } from './DashboardPage'

const point = (label: string, recorded_at: string, open: number, exploited: number) => ({
  id: label, label, recorded_at, zero_trust_score_pct: 50, open_findings: open, kev_findings: exploited, overdue_48h_sla: 0, essential_eight_ml: 'ML0',
})
const history = [point('1 Oct', '2026-10-01T02:00:00Z', 9000, 1), point('19 Dec', '2026-12-19T02:00:00Z', 5000, 1), point('Now', '2026-12-26T02:00:00Z', 4300, 3)]

const data = (over: Partial<DashboardPayload> = {}): DashboardPayload => ({
  organisation_name: 'Example Agency',
  deployment_region: 'Australia East',
  attention: [
    { level: 'critical', title: '2 updates are overdue', detail: 'Chrome and Firefox.', action: 'See updates', page: 'vulnerabilities' },
    { level: 'warning', title: '1 fix is waiting for approval', detail: 'Update 7-Zip.', action: 'Review', page: 'auto-heal' },
  ],
  estate_health: {
    overall_score_pct: 60, total_devices: 1200, auto_heal_opt_in_devices: 900, open_findings: 4300, extreme_findings: 1, high_findings: 2, kev_findings: 3, artex_findings: 0,
    overdue_48h_sla: 6, overdue_14d_sla: 0, due_soon_sla: 0, calculated_at: '2026-12-26T00:00:00Z',
    counters: [{ key: 'device_encryption', label: 'Device Encryption', score_pct: 88, status: 'warning', passing: 1056, total: 1200, summary: 's', action_hint: 'a' }],
  },
  endpoints_silent: 25,
  updates: [
    { key: 'app:chrome', software: 'Google Chrome', kind: 'application', update_to: '159.0', risk_tier: 'high', endpoints: 212, overdue: 14, exploited: 2, due_at: '2026-12-27T00:00:00Z' },
    { key: 'remove:flash', software: 'Adobe Flash Player', kind: 'remove', risk_tier: 'high', endpoints: 1, overdue: 0, exploited: 0, due_at: '2026-12-27T00:00:00Z' },
  ],
  updates_total: 9,
  updates_overdue: 2,
  essential_eight_overall_ml: 'ML1',
  essential_eight_result: '3 of 8 strategies meet Level 2',
  posture_trends: history,
  ...over,
})

describe('DashboardPage', () => {
  it('leads with what needs attention, and goes to where it can be dealt with', () => {
    const go = vi.fn()
    render(<DashboardPage data={data()} onNavigate={go} onOpenUpdate={vi.fn()} />)
    const items = screen.getAllByRole('listitem').slice(0, 2)
    expect(within(items[0]).getByText('2 updates are overdue')).toBeInTheDocument()
    expect(within(items[0]).getByLabelText('Critical')).toBeInTheDocument()
    expect(within(items[1]).getByLabelText('Warning')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Review' }))
    expect(go).toHaveBeenCalledWith('auto-heal')
  })

  it('opens the part of a page where it can be dealt with', () => {
    const go = vi.fn()
    const attention = [{ level: 'warning' as const, title: '3 endpoints are not fully checked', detail: 'x', action: 'Get the data', page: 'vulnerabilities', query: 'tab=data' }]
    render(<DashboardPage data={data({ attention })} onNavigate={go} onOpenUpdate={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: 'Get the data' }))
    expect(go).toHaveBeenCalledWith('vulnerabilities', { tab: 'data' })
  })

  it('says which way each number is moving', () => {
    render(<DashboardPage data={data()} onNavigate={vi.fn()} onOpenUpdate={vi.fn()} />)
    expect(screen.getByText('4,300')).toBeInTheDocument()
    expect(screen.getByText('700 fewer than a week ago')).toHaveClass('text-good')
    expect(screen.getByText('2 more than a week ago')).toHaveClass('text-critical')
    expect(screen.getByText('1,175 of 1,200')).toBeInTheDocument()
    expect(screen.getByText('Level 1')).toBeInTheDocument()
    expect(screen.getByText('3 of 8 strategies meet Level 2')).toBeInTheDocument()
    const chart = screen.getByRole('img', { name: 'Vulnerabilities over time: 1 Oct 9,000, 19 Dec 5,000, Now 4,300' })
    fireEvent.keyDown(chart, { key: 'ArrowLeft' })
    expect(screen.getByText('19 Dec: 5,000')).toBeInTheDocument()
  })

  it('names the date when there is less than a week of history, or a gap in it', () => {
    const { rerender } = render(<DashboardPage data={data({ posture_trends: [point('24 Dec', '2026-12-24T02:00:00Z', 4000, 3), history[2]] })} onNavigate={vi.fn()} onOpenUpdate={vi.fn()} />)
    expect(screen.getByText('300 more than on 24 Dec')).toBeInTheDocument()
    expect(screen.getByText('The same as on 24 Dec')).toBeInTheDocument()
    rerender(<DashboardPage data={data({ posture_trends: [history[0], history[2]] })} onNavigate={vi.fn()} onOpenUpdate={vi.fn()} />)
    expect(screen.getByText('4,700 fewer than on 1 Oct')).toBeInTheDocument()
  })

  it('lists the first updates and how well endpoints are protected', () => {
    const open = vi.fn()
    render(<DashboardPage data={data()} onNavigate={vi.fn()} onOpenUpdate={open} />)
    expect(screen.getByText('Update to 159.0 or later')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Google Chrome' }))
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ key: 'app:chrome' }))
    expect(screen.getByText('1,056 of 1,200 endpoints')).toBeInTheDocument()
    expect(screen.getByText('14 overdue')).toBeInTheDocument()
    expect(screen.getByText(/The vendor no longer supports it/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'All 9 updates' })).toBeInTheDocument()
    expect(screen.getByRole('meter', { name: 'Disk encrypted' })).toHaveAttribute('aria-valuenow', '88')
  })

  it('does not show figures it does not have', () => {
    render(<DashboardPage data={data({ attention: [], updates: [], updates_total: 0, posture_trends: [] })} onNavigate={vi.fn()} onOpenUpdate={vi.fn()} />)
    expect(screen.getByText('Nothing right now.')).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: /over time/ })).not.toBeInTheDocument()
  })

  it('does not make a new server look safe', () => {
    const empty = data({ attention: [], updates: [], updates_total: 0, posture_trends: [], endpoints_silent: 0 })
    empty.estate_health = { ...empty.estate_health, total_devices: 0, open_findings: 0, kev_findings: 0, counters: [] }
    render(<DashboardPage data={empty} onNavigate={vi.fn()} onOpenUpdate={vi.fn()} />)
    expect(screen.getAllByText('Not known')).toHaveLength(2)
    expect(screen.getByText('None yet')).toBeInTheDocument()
    expect(screen.queryByText(/up to date/)).toBeNull()
    expect(screen.queryByText('No attack paths were found.')).toBeNull()
  })
})
