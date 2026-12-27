import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Endpoint, Principal } from '../lib/types'
import { DevicesPage } from './DevicesPage'

afterEach(() => vi.unstubAllGlobals())
window.scrollTo = () => undefined

const device = (hostname: string, over: Partial<Endpoint> = {}): Endpoint => ({
  id: hostname, hostname, fqdn: '', os: 'windows', os_name: 'Windows 11', os_version: '25H2', os_build: '', arch: 'amd64', ip_address: '10.0.0.1', internet_facing: false, criticality: 'medium',
  rollout_ring: 'pilot', auto_heal_opt_in: true, auto_heal_permitted: true, agent_version: '1.0', hardware: { manufacturer: 'M', model: 'X', serial_number: 'S', secure_boot: true, tpm_version: '2.0' } as Endpoint['hardware'],
  security_posture: { av_product: 'Defender', av_realtime_protection: true } as Endpoint['security_posture'], local_admins: [], benchmarks: [], tags: [], open_vuln_count: 0, critical_vuln_count: 0,
  last_seen_at: new Date(Date.now() - 5 * 60_000).toISOString(), problems: [], ...over,
})
const disk = { id: 'disk', text: 'Its disk is not encrypted', serious: true, fix_id: 'enable_bitlocker' }

function show(devices: Endpoint[], permissions = ['devices:read', 'devices:write', 'heal:plan', 'reports:export']) {
  const sent: Array<{ method: string; url: string; body: unknown }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method !== 'GET') sent.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined })
      let body: unknown = { devices, updated: 2 }
      const one = devices.find((d) => url.endsWith(`/devices/${d.id}`))
      if (one) body = { device: one, problems: one.problems, updates: [] }
      else if (url.endsWith('/hosts')) body = { hosts: [{ hostname: 'SYD-02', total_paths: 4, critical_paths: 1 }] }
      else if (url.endsWith('/software')) body = { items: [] }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
  const who: Principal = { id: 'x', email: 'x@example.org', display_name: 'X', role: 'operator', auth_provider: 'local_demo', permissions }
  const onPlanFix = vi.fn()
  const onInspectAttackPaths = vi.fn()
  render(<DevicesPage principal={who} onPlanFix={onPlanFix} onInspectAttackPaths={onInspectAttackPaths} />)
  return { sent, onPlanFix, onInspectAttackPaths }
}

describe('Endpoints', () => {
  it('lists the endpoints in most trouble first, and says what is wrong with each', async () => {
    const { onInspectAttackPaths } = show([device('SYD-01'), device('SYD-02'), device('SYD-03', { problems: [disk] })])
    const rows = await screen.findAllByTestId('endpoint')
    expect(rows.map((r) => within(r).getByRole('rowheader').textContent)).toEqual(['SYD-02', 'SYD-03', 'SYD-01'].map((h) => `${h}Windows 11 25H2`))
    expect(rows[1]).toHaveTextContent('Its disk is not encrypted')
    expect(rows[2]).toHaveTextContent('Nothing found')
    expect(rows[2]).toHaveTextContent('5 minutes ago')
    fireEvent.click(screen.getByRole('button', { name: '4 attack paths through SYD-02' }))
    expect(onInspectAttackPaths).toHaveBeenCalledWith('SYD-02')
  })

  it('finds endpoints by tag and by what is true of them', async () => {
    show([device('SYD-01', { tags: ['crown-jewel:board-papers'] }), device('SYD-02', { auto_heal_opt_in: false })])
    await screen.findAllByTestId('endpoint')
    fireEvent.change(screen.getByLabelText('Search'), { target: { value: 'board papers' } })
    await waitFor(() => expect(screen.getAllByTestId('endpoint')).toHaveLength(1))
    expect(screen.getByText('Important: board papers')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Search'), { target: { value: '' } })
    fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'readonly' } })
    await waitFor(() => expect(screen.getAllByTestId('endpoint')).toHaveLength(1))
    expect(screen.getByRole('button', { name: 'SYD-02' })).toBeInTheDocument()
  })

  it('changes many at once, and only what was chosen', async () => {
    const { sent } = show([device('SYD-01'), device('SYD-02')])
    fireEvent.click(await screen.findByLabelText('Choose every endpoint shown'))
    const form = screen.getByRole('form', { name: 'Change the chosen endpoints' })
    expect(within(form).getByRole('button', { name: 'Save' })).toBeDisabled()
    fireEvent.change(within(form).getByLabelText('Auto-Heal'), { target: { value: 'stop' } })
    fireEvent.click(within(form).getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Changed 2 endpoints.')).toBeInTheDocument()
    expect(sent[0].body).toEqual({ device_ids: expect.arrayContaining(['SYD-01', 'SYD-02']), auto_heal_permitted: false })
  })

  it('puts a large choice in a domain, a part at a time', async () => {
    const servers = Array.from({ length: 450 }, (_, i) => device(`SRV-${i}`, { os_name: 'Windows Server 2022', domains: [] }))
    const { sent } = show([device('PC-01', { domains: ['user-devices'] }), ...servers])
    await screen.findAllByTestId('endpoint')
    fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'nodomain' } })
    await waitFor(() => expect(screen.queryByRole('button', { name: 'PC-01' })).not.toBeInTheDocument())
    fireEvent.click(screen.getByLabelText('Choose every endpoint shown'))
    fireEvent.change(screen.getByLabelText('Domain in ASD Essentials'), { target: { value: 'add business-systems' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(sent).toHaveLength(3))
    const bodies = sent.map((s) => s.body as { device_ids: string[]; add_domain: string })
    expect(bodies.map((b) => b.device_ids.length)).toEqual([200, 200, 50])
    expect(bodies.every((b) => b.add_domain === 'business-systems')).toBe(true)
    expect(new Set(bodies.flatMap((b) => b.device_ids))).toEqual(new Set(servers.map((s) => s.id)))
  })

  it('opens one endpoint, hands its fix to Auto-Heal, and keeps the tag format out of sight', async () => {
    const { sent, onPlanFix } = show([device('SYD-01', { problems: [disk], tags: ['executive'] })])
    fireEvent.click(await screen.findByRole('button', { name: 'SYD-01' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Fix with Auto-Heal: Its disk is not encrypted' }))
    expect(onPlanFix).toHaveBeenCalledWith({ action_type: 'benchmark_fix', benchmark_fix_id: 'enable_bitlocker', device: { id: 'SYD-01', hostname: 'SYD-01' } })
    fireEvent.change(screen.getByLabelText('Important for'), { target: { value: 'Board Papers' } })
    fireEvent.click(screen.getAllByRole('button', { name: 'Add' })[0])
    await waitFor(() => expect(sent[0]?.body).toEqual({ tags: ['executive', 'crown-jewel:board-papers'] }))
  })

  it('shows a viewer the facts without the controls', async () => {
    show([device('SYD-01', { problems: [disk] })], ['devices:read'])
    fireEvent.click(await screen.findByRole('button', { name: 'SYD-01' }))
    expect(await screen.findByText('Its disk is not encrypted')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Fix/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add' })).not.toBeInTheDocument()
    expect(screen.getByLabelText(/^Group/)).toBeDisabled()
  })
})
