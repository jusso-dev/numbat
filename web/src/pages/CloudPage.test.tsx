import { fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { CloudFinding, CloudService, Principal } from '../lib/types'
import { CloudPage } from './CloudPage'

const principal = (...permissions: string[]) => ({ email: 'a@example.org', role: 'analyst', permissions }) as unknown as Principal
const finding = (over: Partial<CloudFinding>): CloudFinding => ({
  id: 'X', area: 'Network', severity: 'medium', title: 'It is closed', problem: 'It is open', why: 'Somebody could get in.', fix: 'Close it.', learn: 'https://learn.microsoft.com/x',
  status: 'fail', found: '1 of 2 things.', wrong: [], wrong_total: 0, unsure: [], unsure_total: 0, ...over,
})
const azure = (over: Partial<CloudService>): CloudService => ({ id: 'azure', name: 'Azure', connected: true, snapshot: null, ...over })
const devops = (over: Partial<CloudService>): CloudService => ({ id: 'azure_devops', name: 'Azure DevOps', connected: true, snapshot: null, ...over })
const atlassian = (over: Partial<CloudService>): CloudService => ({ id: 'atlassian', name: 'Jira and Confluence', connected: true, snapshot: null, ...over })
const show = (services: CloudService[], permissions: string[] = [], onInspectAttackPaths?: (query?: string) => void) => {
  const fetched = vi.fn(async (_path: string, _init?: RequestInit) => new Response(JSON.stringify({ services })))
  vi.stubGlobal('fetch', fetched)
  render(<CloudPage principal={principal(...permissions)} onInspectAttackPaths={onInspectAttackPaths} />)
  return fetched
}
afterEach(() => vi.unstubAllGlobals())

describe('Cloud settings', () => {
  it('puts the worst first, and names what to change', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'low', severity: 'low', problem: 'A small thing' }),
      finding({ id: 'crit', severity: 'critical', problem: 'A door is open', wrong: [{ id: 'r', name: 'nsg-1', where: 'Production, rg', note: 'Remote Desktop (3389)' }], wrong_total: 60 }),
      finding({ id: 'ok', status: 'pass', title: 'A closed door' }),
    ] } })])
    const rows = await screen.findAllByTestId('cloud-finding')
    expect(rows[0]).toHaveTextContent(/Critical.*A door is open/)
    expect(screen.getByRole('heading', { name: 'Azure: 2 of 3 checks need attention' })).toBeVisible()
    fireEvent.click(within(rows[0]).getByText('A door is open'))
    expect(within(rows[0]).getByText('nsg-1')).toBeVisible()
    expect(within(rows[0]).getByText('These are the first 1 of 60.')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Read again' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'See attack paths' })).toBeNull()
  })

  it('does not count what nobody knows as passed', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ status: 'not_assessed', found: 'Numbat could not read your storage accounts: the app is not allowed to read this.' })] } })])
    expect(await screen.findByRole('heading', { name: 'Azure: nothing could be checked' })).toBeVisible()
    expect(screen.getByText(/not allowed to read this/)).toBeInTheDocument()
    expect(screen.queryByText(/pass$|passes/)).toBeNull()
  })

  it('says how many are not known beside the ones that pass', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], unread: { recommendations: 'the app is not allowed to read this' }, findings: [finding({ id: 'a', status: 'pass' }), finding({ id: 'b', status: 'not_assessed' }), finding({ id: 'c', status: 'not_assessed' })] } })])
    expect(await screen.findByRole('heading', { name: 'Azure: 1 of 3 checks pass, and 2 are not known' })).toBeVisible()
    expect(screen.getByText(/recommends could not be read: the app is not allowed/)).toBeVisible()
  })

  it('says why a reading failed, and that the results are older', async () => {
    show([azure({ problem: 'signing in to Azure failed: it did not accept the sign-in', snapshot: { synced_at: '2026-12-01T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ status: 'pass' })] } })], ['m365:sync'])
    expect(await screen.findByText(/did not accept the sign-in\. You see what was found before that\./)).toBeVisible()
    expect(screen.getByRole('button', { name: 'Read again' })).toBeVisible()
  })

  it('says how to connect it', async () => {
    show([azure({ connected: false })], ['m365:sync'])
    expect(await screen.findByRole('heading', { name: 'Azure is not connected' })).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Read again' })).toBeNull()
  })

  it('shows See attack paths for a single failing Azure service even without sync permission', async () => {
    const inspect = vi.fn()
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ id: 'AZ-NETWORK-REMOTE', status: 'fail' })] } })], [], inspect)
    const btn = await screen.findByRole('button', { name: 'See attack paths' })
    fireEvent.click(btn)
    expect(inspect).toHaveBeenCalledWith('Azure')
    expect(screen.queryByRole('button', { name: 'Read again' })).toBeNull()
  })

  it('queries Azure DevOps when only Azure DevOps has failing findings', async () => {
    const inspect = vi.fn()
    show([
      azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ id: 'AZ-1', status: 'pass' })] } }),
      devops({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['org'], advice: [], findings: [finding({ id: 'DO-PROJECT-PUBLIC', status: 'fail' })] } }),
    ], [], inspect)
    fireEvent.click(await screen.findByRole('button', { name: 'See attack paths' }))
    expect(inspect).toHaveBeenCalledWith('Azure DevOps')
  })

  it('queries Atlassian when only Atlassian has failing findings', async () => {
    const inspect = vi.fn()
    show([atlassian({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['example.atlassian.net'], advice: [], findings: [finding({ id: 'AT-JIRA-PROJECTS', status: 'fail' })] } })], [], inspect)
    fireEvent.click(await screen.findByRole('button', { name: 'See attack paths' }))
    expect(inspect).toHaveBeenCalledWith('Atlassian')
  })

  it('queries cloud when multiple connected cloud services have failing findings', async () => {
    const inspect = vi.fn()
    show([
      azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ id: 'AZ-NETWORK-REMOTE', status: 'fail' })] } }),
      atlassian({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['example.atlassian.net'], advice: [], findings: [finding({ id: 'AT-CONFLUENCE-SPACES', status: 'fail' })] } }),
    ], ['m365:sync'], inspect)
    fireEvent.click(await screen.findByRole('button', { name: 'See attack paths' }))
    expect(inspect).toHaveBeenCalledWith('cloud')
    expect(screen.getByRole('button', { name: 'Read again' })).toBeVisible()
  })

  it('hides See attack paths when no connected service has failing findings or no callback is passed', async () => {
    const inspect = vi.fn()
    show([
      azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ status: 'pass' }), finding({ id: 'u', status: 'not_assessed' })] } }),
      atlassian({ connected: false, snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['example.atlassian.net'], advice: [], findings: [finding({ id: 'AT-JIRA-PROJECTS', status: 'fail' })] } }),
    ], ['m365:sync'], inspect)
    expect(await screen.findByRole('button', { name: 'Read again' })).toBeVisible()
    expect(screen.queryByRole('button', { name: 'See attack paths' })).toBeNull()
  })

  it('shows area labels and hides the area filter for single-area services', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'net-1', area: 'Network', problem: 'Remote access is open' }),
      finding({ id: 'net-2', area: 'Network', status: 'pass', title: 'Database ports closed' }),
    ] } })])
    const rows = await screen.findAllByTestId('cloud-finding')
    expect(within(rows[0]).getByText('Network')).toBeVisible()
    expect(screen.queryByLabelText('Area')).toBeNull()
  })

  it('filters cloud findings by area and restores all checks when reset', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'net-1', area: 'Network', problem: 'Remote access is open' }),
      finding({ id: 'sto-1', area: 'Storage', problem: 'Storage allows public access' }),
      finding({ id: 'cmp-1', area: 'Compute', status: 'pass', title: 'Managed disks are private' }),
    ] } })])
    const select = await screen.findByLabelText('Area')
    expect(screen.getAllByTestId('cloud-finding')).toHaveLength(2)

    fireEvent.change(select, { target: { value: 'Storage' } })
    expect(screen.getByText('Showing checks in Storage.')).toBeVisible()
    const storageRows = screen.getAllByTestId('cloud-finding')
    expect(storageRows).toHaveLength(1)
    expect(storageRows[0]).toHaveTextContent('Storage allows public access')
    expect(screen.queryByText('Remote access is open')).toBeNull()

    fireEvent.change(select, { target: { value: 'Compute' } })
    expect(screen.getByText('No checks need attention in Compute.')).toBeVisible()
    expect(screen.queryAllByTestId('cloud-finding')).toHaveLength(0)

    fireEvent.change(select, { target: { value: '' } })
    expect(screen.getAllByTestId('cloud-finding')).toHaveLength(2)
  })

  it('filters cloud findings by severity and resets with Clear filters', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'crit-1', area: 'Network', severity: 'critical', problem: 'Remote access is open' }),
      finding({ id: 'high-1', area: 'Storage', severity: 'high', problem: 'Storage allows anonymous access' }),
      finding({ id: 'med-1', area: 'Storage', severity: 'medium', problem: 'Storage allows older TLS' }),
    ] } })])
    const sev = await screen.findByLabelText('Severity')
    fireEvent.change(sev, { target: { value: 'high' } })
    expect(screen.getByText('Showing matching checks.')).toBeVisible()
    const rows = screen.getAllByTestId('cloud-finding')
    expect(rows).toHaveLength(1)
    expect(rows[0]).toHaveTextContent('Storage allows anonymous access')
    expect(screen.queryByText('Remote access is open')).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(sev).toHaveValue('')
    expect(screen.getAllByTestId('cloud-finding')).toHaveLength(3)
  })

  it('searches cloud findings by resource name and title, and shows an empty state', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'net-1', area: 'Network', severity: 'high', title: 'Remote access closed', problem: 'Remote access is open', wrong: [{ id: 'r1', name: 'nsg-1', where: 'Production, rg', note: 'RDP' }] }),
      finding({ id: 'sto-1', area: 'Storage', severity: 'medium', title: 'Storage TLS enforced', status: 'pass' }),
    ] } })])
    const search = await screen.findByLabelText('Filter checks')
    fireEvent.change(search, { target: { value: 'nsg-1' } })
    expect(screen.getAllByTestId('cloud-finding')).toHaveLength(1)
    expect(screen.getByText('Remote access is open')).toBeVisible()

    fireEvent.change(search, { target: { value: 'TLS enforced' } })
    expect(screen.queryAllByTestId('cloud-finding')).toHaveLength(0)
    expect(screen.getByText('No checks need attention for the current filters.')).toBeVisible()
    expect(screen.getByText('1 check passes')).toBeVisible()

    fireEvent.change(search, { target: { value: 'does-not-exist' } })
    expect(screen.getByText('No checks match the current filters.')).toBeVisible()
  })

  it('combines area and severity filters', async () => {
    show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [
      finding({ id: 'net-high', area: 'Network', severity: 'high', problem: 'Remote access is open' }),
      finding({ id: 'sto-high', area: 'Storage', severity: 'high', problem: 'Storage allows anonymous access' }),
      finding({ id: 'sto-med', area: 'Storage', severity: 'medium', problem: 'Storage allows older TLS' }),
    ] } })])
    const areaSelect = await screen.findByLabelText('Area')
    const sevSelect = screen.getByLabelText('Severity')
    fireEvent.change(areaSelect, { target: { value: 'Storage' } })
    fireEvent.change(sevSelect, { target: { value: 'high' } })
    const rows = screen.getAllByTestId('cloud-finding')
    expect(rows).toHaveLength(1)
    expect(rows[0]).toHaveTextContent('Storage allows anonymous access')
    expect(screen.queryByText('Remote access is open')).toBeNull()
    expect(screen.queryByText('Storage allows older TLS')).toBeNull()
  })

  it('exports cloud settings CSV when connected', async () => {
    URL.createObjectURL = vi.fn(() => 'blob:cloud')
    URL.revokeObjectURL = vi.fn()
    const fetched = show([azure({ snapshot: { synced_at: '2026-12-27T00:00:00Z', scope: ['Production'], advice: [], findings: [finding({ status: 'pass' })] } })])
    const btn = await screen.findByRole('button', { name: 'Export CSV' })
    fireEvent.click(btn)
    await vi.waitFor(() => expect(fetched).toHaveBeenCalledWith('/api/v1/cloud?format=csv', expect.anything()))
  })

  it('hides Export CSV when no cloud service is connected', async () => {
    show([azure({ connected: false })])
    expect(await screen.findByRole('heading', { name: 'Azure is not connected' })).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Export CSV' })).toBeNull()
  })
})
