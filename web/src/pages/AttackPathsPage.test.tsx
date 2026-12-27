import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AttackPathData } from '../lib/api'
import type { AttackPathRemediation, DiscoveredAttackPath, Principal } from '../lib/types'
import { AttackPathsPage } from './AttackPathsPage'

afterEach(() => vi.unstubAllGlobals())

const fix = (id: string, over: Partial<AttackPathRemediation> = {}): AttackPathRemediation => ({
  id, title: `Fix ${id}`, kind: 'x', auto_heal_ready: false, summary: `Does ${id}.`, breaks: true, ...over,
})
const path = (n: number, over: Partial<DiscoveredAttackPath> = {}): DiscoveredAttackPath => ({
  id: `AP-${n}`, title: `Path ${n}`, severity: 'high', risk_score: 70, entry_vector: 'internet', crown_jewel: 'Email', likelihood: 'It is easy.', business_risk: 'They read email.',
  blast_radius: 1, mitre_tactics: [], mitre_techniques: ['T1190'], affected_hosts: [`HOST-${n}`],
  nodes: [{ id: 'a', type: 'entry_point', label: 'The internet', severity: 'high' }, { id: 'b', type: 'crown_jewel', label: 'Email', severity: 'high' }],
  edges: [{ from: 'a', to: 'b', technique_id: 'T1190', technique_name: 'Exploit', label: 'x', evidence: 'Seen', exploitability: 0.9 }],
  steps: ['They get in.', 'They read email.'], choke_point_ids: [], break_the_chain: [fix('one')], defender_kql: 'DeviceInfo', ...over,
})

function estate(paths: DiscoveredAttackPath[], total = paths.length): AttackPathData {
  return {
    matched: total,
    history: [],
    assignments: [{ path_id: 'AP-2', owner_email: 'sam@example.org', status: 'remediating', due_at: '2026-12-01T00:00:00Z', updated_by: 'x', updated_at: '', overdue: true }],
    analysis: {
      summary: {
        total_paths: total, critical_paths: 1, high_paths: 1, medium_paths: 0, total_nodes: 0, total_edges: 0, entry_points_count: 0, crown_jewels_exposed: 0, top_choke_points_count: 0,
        aggregate_exposure_score: 0, generated_at: '',
      },
      paths,
      choke_points: [
        { id: 'one', title: 'Fix one', category: 'x', severity: 'high', paths_broken: 2, risk_reduction_pct: 1, affected_path_ids: [], affected_hosts: [], effort_level: 'low', remediation: fix('one', { auto_heal_ready: true }) },
        { id: 'two', title: 'Fix two', category: 'x', severity: 'high', paths_broken: 0, needed_by: 1, risk_reduction_pct: 1, affected_path_ids: [], affected_hosts: [], remediation: fix('two') },
      ],
      graph_nodes: [],
      graph_edges: [],
    },
  } as AttackPathData
}

const viewer: Principal = { id: 'v', email: 'sam@example.org', display_name: 'Sam', role: 'viewer', auth_provider: 'local_demo', permissions: ['devices:read'] }
const operator: Principal = { ...viewer, role: 'operator', permissions: ['devices:read', 'devices:write', 'heal:plan', 'scans:run', 'reports:export'] }

function serve(reply: (url: string, init?: RequestInit) => unknown) {
  const fetcher = vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
    Promise.resolve(new Response(JSON.stringify(reply(String(input), init)), { status: 200, headers: { 'Content-Type': 'application/json' } })),
  )
  vi.stubGlobal('fetch', fetcher)
  return fetcher
}
const page = (who: Principal, over = {}) => <AttackPathsPage principal={who} onPlanFix={vi.fn()} onNavigate={vi.fn()} {...over} />

describe('AttackPathsPage', () => {
  it('explains a path, and separates what breaks it from what only helps', async () => {
    const plan = vi.fn()
    const p1 = path(1, {
      severity: 'critical',
      break_the_chain: [fix('alone', { auto_heal_ready: true }), fix('b', { breaks: false }), fix('c', { breaks: false }), fix('helps', { breaks: false })],
      needs_all: ['b', 'c'],
    })
    serve(() => estate([p1, path(2)]))
    render(page(operator, { onPlanFix: plan }))
    expect(await screen.findByRole('heading', { name: 'There are 2 ways an attacker could reach something important' })).toBeInTheDocument()
    expect(screen.getByText('1 is critical, which means someone outside could do it today.')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /Path 1/ }))
    const row = within(screen.getAllByTestId('path')[0])
    const under = (heading: string) => within(row.getByRole('heading', { name: heading }).parentElement!)
    expect(under('This breaks it').getByText('Fix alone')).toBeInTheDocument()
    expect(under('So do these, together').getAllByRole('listitem')).toHaveLength(2)
    expect(under('These make it harder, but do not break it').getByText('Fix helps')).toBeInTheDocument()
    fireEvent.click(row.getByRole('button', { name: 'Fix with Auto-Heal' }))
    expect(plan).toHaveBeenCalledWith(expect.objectContaining({ id: 'alone' }))
  })

  it('filters by who is responsible, and lets a viewer change nothing', async () => {
    serve(() => estate([path(1), path(2)]))
    render(page(viewer))
    fireEvent.change(await screen.findByLabelText('Who is responsible'), { target: { value: 'mine' } })
    await waitFor(() => expect(screen.getAllByTestId('path')).toHaveLength(1))
    expect(screen.getByText('Overdue, sam@example.org')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Path 2/ }))
    expect(screen.getByText(/It was due on/)).toBeInTheDocument()
    for (const name of ['Check again', 'Accept the risk for now', 'Change who is responsible', 'Download as a runbook']) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
  })

  it('opens the path another page asked for, even when it is not among the most serious', async () => {
    const fetcher = serve((url) => (url.includes('q=AP-900') ? { ...estate([path(900)], 5000), matched: 1 } : estate([path(1), path(2)], 5000)))
    window.history.replaceState(null, '', '/attack-paths?path=AP-900')
    render(page(viewer))
    expect(await screen.findByRole('heading', { name: 'How it could happen' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Path 900/ })).toHaveAttribute('aria-expanded', 'true')
    expect(fetcher).toHaveBeenCalledTimes(2)
  })

  it('has the server search when it holds more paths than it sent', async () => {
    const fetcher = serve(() => estate([path(1), path(2)], 5000))
    render(page(viewer))
    expect(await screen.findByText(/These are the 2 most serious paths of 5,000 paths/)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Search paths'), { target: { value: 'HOST-2' } })
    await waitFor(() => expect(fetcher.mock.calls.some(([url]) => String(url).endsWith('?q=HOST-2'))).toBe(true))
  })

  it('shows what the chosen fixes achieve, and ignores an answer that arrives late', async () => {
    const waiting: Array<(r: Response) => void> = []
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL) =>
        String(input).endsWith('/simulate')
          ? new Promise<Response>((resolve) => waiting.push(resolve))
          : Promise.resolve(new Response(JSON.stringify(estate([path(1), path(2)])), { status: 200 })),
      ),
    )
    const answer = (ids: string[], closed: number, left: number) =>
      new Response(JSON.stringify({ simulation: { selected_choke_point_ids: ids, paths_broken_count: closed, before: { total_paths: 2, critical_paths: 1 }, after: { critical_paths: left } } }), { status: 200 })
    render(page(operator))
    fireEvent.click(await screen.findByRole('tab', { name: 'Fixes' }))
    expect(screen.getByText('Needed for 1 path, with other fixes')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Fix one' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Fix two' }))
    await waitFor(() => expect(waiting).toHaveLength(2))
    await act(async () => {
      waiting[1](answer(['one', 'two'], 2, 0))
      await Promise.resolve()
    })
    await act(async () => {
      waiting[0](answer(['one'], 1, 1))
      await Promise.resolve()
    })
    expect(await screen.findByText('These 2 fixes would close 2 of 2 paths')).toBeInTheDocument()
    expect(screen.getByText('No critical paths would be left.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Plan 1 of them with Auto-Heal' })).toBeInTheDocument()
  })
})
