import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { SoftwareUpdate, UpdateEndpoint } from '../lib/types'
import { UpdateList } from './UpdateList'

const HOUR = 60 * 60 * 1000
const inHours = (h: number) => new Date(Date.now() + h * HOUR).toISOString()

const endpoint = (over: Partial<UpdateEndpoint> = {}): UpdateEndpoint => ({
  device_id: 'd1',
  hostname: 'CBR-WS-01',
  ring: 'pilot',
  installed: '142.0.1',
  cves: 2,
  exploited: 1,
  risk_tier: 'high',
  internet_facing: false,
  overdue: false,
  in_progress: false,
  due_at: inHours(30),
  ...over,
})

const update = (over: Partial<SoftwareUpdate> = {}): SoftwareUpdate => ({
  key: 'application:google_chrome',
  software: 'Google Chrome',
  installed_name: 'Google Chrome',
  kind: 'application',
  update_to: '143.0.10',
  winget_id: 'Google.Chrome',
  cves: 4032,
  exploited: ['CVE-2026-2000'],
  risk_score: 80,
  risk_tier: 'high',
  overdue: 0,
  in_progress: 0,
  due_at: inHours(30),
  endpoints: [endpoint()],
  worst_cve: 'CVE-2026-2000',
  worst_cve_title: 'Use after free in V8',
  ...over,
})

const windows = update({
  key: 'operating_system:windows',
  software: 'Windows 11 24H2',
  kind: 'operating_system',
  update_to: '26100.9974',
  winget_id: undefined,
  exploited: [],
  overdue: 1,
  endpoints: [endpoint({ hostname: 'SYD-WS-07', overdue: true, due_at: inHours(-72) })],
})
const flash = update({
  key: 'remove:flash',
  software: 'Adobe Flash Player',
  kind: 'remove',
  update_to: undefined,
  winget_id: undefined,
  exploited: [],
})

describe('UpdateList', () => {
  it('says what to do for each piece of software, and offers Auto-Heal only where it can help', () => {
    const onPlan = vi.fn()
    render(<UpdateList updates={[update(), windows, flash]} canPlan onPlan={onPlan} />)
    const [chrome, os, eol] = screen.getAllByTestId('update')
    expect(within(chrome).getByText('Update to 143.0.10 or later.')).toBeInTheDocument()
    expect(within(chrome).getByText('4,032 CVEs')).toBeInTheDocument()
    expect(within(chrome).getByText('Due in 30 hours')).toBeInTheDocument()
    expect(within(os).getByText('1 overdue')).toBeInTheDocument()
    expect(within(os).queryByRole('button', { name: 'Fix with Auto-Heal' })).not.toBeInTheDocument()
    expect(within(eol).getByText(/Remove it/)).toBeInTheDocument()

    fireEvent.click(within(chrome).getByRole('button', { name: 'Fix with Auto-Heal' }))
    expect(onPlan).toHaveBeenCalledWith(expect.objectContaining({ software: 'Google Chrome' }))
  })

  it('lists the endpoints that need an update', () => {
    render(<UpdateList updates={[windows]} canPlan={false} onPlan={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: /Windows 11 24H2/ }))
    expect(screen.getByText('SYD-WS-07')).toBeInTheDocument()
    expect(screen.getByText('Overdue by 3 days')).toBeInTheDocument()
    expect(screen.getByText(/Auto-Heal does not install operating system updates/)).toBeInTheDocument()
  })

  it('finds updates by endpoint, and can show only what is used in attacks', async () => {
    render(<UpdateList updates={[update(), windows]} canPlan={false} onPlan={vi.fn()} />)
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search' }), { target: { value: 'syd-ws' } })
    await waitFor(() => expect(screen.queryByText('Google Chrome')).not.toBeInTheDocument())
    expect(screen.getByText('Windows 11 24H2')).toBeInTheDocument()

    fireEvent.click(screen.getByLabelText('Used in attacks'))
    await waitFor(() => expect(screen.getByText('Nothing matches.')).toBeInTheDocument())
  })

  it('shows part of a long endpoint list until asked for the rest', () => {
    const many = Array.from({ length: 60 }, (_, i) => endpoint({ device_id: `d${i}`, hostname: `WS-${i}` }))
    render(<UpdateList updates={[update({ endpoints: many })]} canPlan={false} onPlan={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: /Google Chrome/ }))
    expect(screen.queryByText('WS-59')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show all 60 endpoints' }))
    expect(screen.getByText('WS-59')).toBeInTheDocument()
  })

  it('only says that nothing was found when something was checked', () => {
    const { rerender } = render(<UpdateList updates={[]} endpoints={0} canPlan={false} onPlan={vi.fn()} />)
    expect(screen.getByText(/nothing has been checked/)).toBeInTheDocument()
    rerender(<UpdateList updates={[]} endpoints={3} canPlan={false} onPlan={vi.fn()} />)
    expect(screen.getByText(/No known vulnerabilities were found/)).toBeInTheDocument()
  })
})
