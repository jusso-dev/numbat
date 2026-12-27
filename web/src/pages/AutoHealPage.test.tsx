import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { FixRequest } from '../lib/heal'
import type { HealJob, HealPreflightReport, HealTask, Principal } from '../lib/types'
import { AutoHealPage } from './AutoHealPage'

afterEach(() => vi.unstubAllGlobals())

const task = (hostname: string, ring: HealTask['ring'], status: string, over: Partial<HealTask> = {}): HealTask => ({
  id: hostname, job_id: 'j', device_id: hostname, hostname, ring, action_type: 'winget_upgrade', command_preview: 'winget upgrade --id 7zip.7zip', dry_run: false, status, exit_code: 0, ...over,
})
const job = (over: Partial<HealJob> = {}): HealJob => ({
  id: 'j', title: 'Update 7-Zip', action_type: 'winget_upgrade', package_id: '7zip.7zip', package_name: '7-Zip', target_version: '24.09',
  current_ring: 'canary', target_rings: ['canary', 'pilot', 'broad'], dry_run: false, requires_approval: true, approval_status: 'pending', requested_by: 'liam@example.gov.au',
  respect_maintenance_window: true, failure_threshold_pct: 25, status: 'pending_approval', created_at: '2026-12-26T00:00:00Z',
  tasks: [task('C1', 'canary', 'pending_approval'), task('P1', 'pilot', 'pending_approval'), task('R1', 'broad', 'skipped_readonly')], ...over,
})
const report = (over: Partial<HealPreflightReport> = {}): HealPreflightReport => ({
  command_preview: 'winget upgrade --id Google.Chrome', matched_endpoints: 4, eligible_count: 2, read_only_skipped_count: 1, not_applicable_count: 1, stale_heartbeat_count: 0,
  ring_breakdown: { canary: 1, pilot: 1, broad: 0 }, devices: [], estimated_cves_closed: 3, attack_paths_broken_count: 1, exposure_reduction_pct: 0, rollback_guidance: 'Put the earlier version back.', ...over,
})

const EVERYTHING = ['heal:read', 'heal:plan', 'heal:request', 'heal:approve', 'heal:execute', 'settings:manage']

function show({ jobs = [] as HealJob[], permissions = EVERYTHING, role = 'admin' as Principal['role'], request = null as FixRequest | null, preflight = report(), selfApproval = false, windows = [] as unknown[] } = {}) {
  const sent: Array<{ method: string; url: string; body: Record<string, unknown> }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method !== 'GET') sent.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : {} })
      let body: unknown = { jobs, self_approval_allowed: selfApproval }
      if (url.endsWith('/preflight')) body = { preflight }
      else if (url.endsWith('/catalogues')) {
        body = { winget_packages: [{ winget_id: 'Google.Chrome', name: 'Google Chrome' }], benchmark_fixes: [{ id: 'disable_smbv1', title: 'Turn off SMBv1', description: 'An old way of sharing files.' }] }
      } else if (url.endsWith('/policies')) body = { policies: [{ id: 'p', name: 'Update 7-Zip', description: '', action_type: 'winget_upgrade', package_id: '7zip.7zip', package_name: '7-Zip' }] }
      else if (url.endsWith('/windows')) body = { windows }
      else if (url.endsWith('/psa')) body = { configs: [], tickets: [] }
      else if (method === 'POST') body = { job: job({ dry_run: Boolean(init?.body && JSON.parse(String(init.body)).dry_run) }) }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
  const who: Principal = { id: 'x', email: 'claire@example.gov.au', display_name: 'Claire', role, auth_provider: 'local_demo', permissions }
  render(<AutoHealPage principal={who} request={request} onRequestTaken={() => undefined} />)
  return sent
}

describe('Auto-Heal', () => {
  it('shows what approval would do, and asks for a reason before skipping the maintenance window', async () => {
    const sent = show({ jobs: [job({ dispatch_hold: 'it waits for the maintenance window "Tuesday nights"', dispatch_opens_at: '2026-12-29T11:00:00Z' })] })
    const card = await screen.findByTestId('rollout')
    expect(card).toHaveTextContent('Updates 7-Zip to version 24.09 or newer on 2 endpoints. 1 endpoint needs it too, but is read-only and will be left alone.')
    expect(card).toHaveTextContent('Once approved, it waits for the maintenance window "Tuesday nights"')

    const approve = within(card).getByRole('button', { name: 'Approve' })
    expect(approve).toBeEnabled()
    fireEvent.click(within(card).getByLabelText(/^Do not wait for the maintenance window/))
    expect(approve).toBeDisabled()
    fireEvent.change(within(card).getByLabelText(/^Reason/), { target: { value: 'Attackers are using this now' } })
    fireEvent.change(within(card).getByLabelText(/^Change ticket/), { target: { value: 'CHG1' } })
    fireEvent.click(approve)
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(sent[0].url).toContain('/jobs/j/approve')
    expect(sent[0].body).toEqual({ reason: 'Attackers are using this now', force_outside_window: true, self_approval: false, change_ticket_id: 'CHG1' })
  })

  it('only lets people approve their own request where the server allows it, and makes them say so', async () => {
    const own = [job({ requested_by: 'Claire@example.gov.au' })]
    show({ jobs: own })
    expect(await screen.findByText('You asked for this, so someone else has to approve it.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
  })

  it('needs both an acknowledgement and a reason for self-approval', async () => {
    show({ jobs: [job({ requested_by: 'claire@example.gov.au' })], selfApproval: true })
    const approve = await screen.findByRole('button', { name: 'Approve' })
    fireEvent.change(screen.getByLabelText(/^Reason/), { target: { value: 'Only administrator on call' } })
    expect(approve).toBeDisabled()
    fireEvent.click(screen.getByLabelText(/I asked for this myself/))
    expect(approve).toBeEnabled()
  })

  it('puts rollouts that stopped first, and asks before stopping one for good', async () => {
    const stopped = job({
      id: 'bad', title: 'Turn off SMBv1', approval_status: 'approved', approved_by: 'd@example.gov.au', status: 'halted',
      tasks: [task('C1', 'canary', 'failed', { error_message: 'Exit code 1603' }), task('P1', 'pilot', 'halted')],
    })
    const ready = job({ id: 'ok', approval_status: 'approved', status: 'ring_completed', tasks: [task('C1', 'canary', 'succeeded', { verification_status: 'verified' }), task('P1', 'pilot', 'pending_approval')] })
    const sent = show({ jobs: [ready, stopped] })
    const [first, second] = await screen.findAllByTestId('rollout')
    expect(first).toHaveTextContent('1 endpoint failed, which is over the 25% limit, so nothing else will run.')
    expect(first).toHaveTextContent('Exit code 1603')
    expect(within(first).getByRole('button', { name: 'Try the failed endpoints again' })).toBeInTheDocument()
    expect(second).toHaveTextContent('1 changed and confirmed')
    expect(within(second).getByRole('button', { name: 'Start pilot' })).toBeInTheDocument()

    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true }
    HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) { this.open = false }
    fireEvent.click(within(second).getByRole('button', { name: 'Stop for good' }))
    expect(sent).toHaveLength(0)
    fireEvent.click(within(second).getByRole('button', { name: 'Stop it' }))
    await waitFor(() => expect(sent[0]?.url).toContain('/jobs/ok/cancel'))
  })

  it('keeps the next group waiting until the fix is proven, unless an approver says why it cannot wait', async () => {
    const unproven = job({
      approval_status: 'approved', approved_by: 'd@example.gov.au', status: 'ring_completed', promote_hold: 'C1 says it worked, but its next inventory has not confirmed it yet',
      tasks: [task('C1', 'canary', 'succeeded', { verification_status: 'pending' }), task('P1', 'pilot', 'pending_approval')],
    })
    HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) { this.open = true }
    HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) { this.open = false }
    const sent = show({ jobs: [unproven] })
    const card = await screen.findByTestId('rollout')
    expect(card).toHaveTextContent('Checking that it worked')
    expect(card).toHaveTextContent('Pilot endpoints have to wait, because C1 says it worked, but its next inventory has not confirmed it yet.')
    expect(within(card).queryByRole('button', { name: 'Start pilot' })).not.toBeInTheDocument()

    fireEvent.click(within(card).getByRole('button', { name: 'Start pilot without waiting' }))
    const dialog = within(within(card).getByRole('dialog', { name: 'Start pilot before this is proven?' }))
    const go = dialog.getByRole('button', { name: 'Start pilot' })
    expect(go).toBeDisabled()
    fireEvent.change(dialog.getByLabelText(/^Reason/), { target: { value: 'Attackers are using this now' } })
    fireEvent.click(go)
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(sent[0]).toMatchObject({ url: '/api/v1/heal/jobs/j/promote-without-proof', body: { reason: 'Attackers are using this now' } })
  })

  it('checks a fix from another page straight away, for that endpoint only, before it can be asked for', async () => {
    const sent = show({ request: { action_type: 'winget_upgrade', package_id: 'Google.Chrome', package_name: 'Google Chrome', target_version: '131', cve_id: 'CVE-1', device: { id: 'd1', hostname: 'SYD-01' } } })
    const result = await screen.findByRole('region', { name: 'What this would change' })
    expect(result).toHaveTextContent('This would change 2 endpoints')
    expect(result).toHaveTextContent('Updates Google Chrome to version 131 or newer: 1 canary, then 1 pilot.')
    expect(result).toHaveTextContent('It closes 3 open vulnerabilities.')
    expect(result).toHaveTextContent('It stops 1 attack path.')
    expect(sent[0].body).toMatchObject({ package_id: 'Google.Chrome', cve_id: 'CVE-1', device_ids: ['d1'] })

    // Changing anything means checking again before it can be asked for.
    fireEvent.click(screen.getByLabelText('Every endpoint that needs it, canary first'))
    expect(screen.queryByRole('button', { name: 'Ask for approval' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show what this would change' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Ask for approval' }))
    await waitFor(() => expect(sent).toHaveLength(3))
    expect(sent[2].body).toMatchObject({ dry_run: false })
    expect(sent[2].body.device_ids).toBeUndefined()
    expect(await screen.findByText('Asked for. Someone else has to approve it before anything changes.')).toBeInTheDocument()
  })

  it('does not offer a request that would change nothing', async () => {
    show({ request: { action_type: 'benchmark_fix', benchmark_fix_id: 'disable_smbv1' }, preflight: report({ eligible_count: 0, ring_breakdown: {}, estimated_cves_closed: 0, attack_paths_broken_count: 0 }) })
    expect(await screen.findByText('This would not change anything')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Ask for approval' })).not.toBeInTheDocument()
  })

  it('lets an analyst save a plan, but not ask for a change', async () => {
    const sent = show({ role: 'analyst', permissions: ['heal:read', 'heal:plan'], request: { action_type: 'benchmark_fix', benchmark_fix_id: 'disable_smbv1' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Save as a plan' }))
    await waitFor(() => expect(sent).toHaveLength(2))
    expect(sent[1].body).toMatchObject({ benchmark_fix_id: 'disable_smbv1', dry_run: true })
    expect(screen.queryByRole('button', { name: 'Ask for approval' })).not.toBeInTheDocument()
  })

  it('keeps a plan for one endpoint to that endpoint', async () => {
    const sent = show({ jobs: [job({ dry_run: true, status: 'dry_run_planned', approval_status: 'not_required', tasks: [task('P1', 'pilot', 'dry_run_ready')] })] })
    fireEvent.click(await screen.findByRole('button', { name: 'Check and ask for it: Update 7-Zip' }))
    await waitFor(() => expect(sent[0]?.body).toMatchObject({ package_id: '7zip.7zip', device_ids: ['P1'] }))
    expect(screen.getByLabelText('Only P1')).toBeChecked()
  })

  it('needs a day before it saves a maintenance window', async () => {
    const sent = show({ windows: [{ id: 'w', name: 'Nights', timezone: 'Australia/Perth', days: ['Tue', 'Thu'], start_hour: 22, end_hour: 5, enabled: true, active_now: false, next_open_at: '2026-12-29T14:00:00Z' }] })
    fireEvent.click(await screen.findByRole('tab', { name: 'Maintenance windows and tickets' }))
    expect(screen.getByText('Tuesday and Thursday, 10 pm to 5 am the next day, Perth time')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Add a window' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Sundays' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(screen.getByText('Choose at least one day.')).toBeInTheDocument()
    fireEvent.click(screen.getByLabelText('Sun'))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(sent).toHaveLength(1))
    expect(sent[0].body).toMatchObject({ name: 'Sundays', days: ['Sun'], start_hour: 22, end_hour: 5, enabled: true })
  })
})
