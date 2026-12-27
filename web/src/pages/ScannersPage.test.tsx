import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Principal, ScanFinding, ScanRun, ScanSchedule } from '../lib/types'
import { ScannersPage } from './ScannersPage'

afterEach(() => vi.unstubAllGlobals())

const finding = (title: string, severity: string, over: Partial<ScanFinding> = {}): ScanFinding => ({
  id: title, severity, category: 'port', title, description: `Why ${title}`, evidence: `Saw ${title}`, remediation: `Fix ${title}`, ...over,
})
const run = (over: Partial<ScanRun>): ScanRun => ({
  id: 'r', scan_type: 'external', target: 'portal.agency.gov.au', collector_name: 'numbat-server', status: 'completed', started_at: '', completed_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
  summary: { ports_open: [443], ports_checked: 20 }, findings: [], earlier: 0, ...over,
})

function show(scans: ScanRun[], schedules: Partial<ScanSchedule>[] = [], permissions = ['scans:read', 'scans:run'], fail = '') {
  const sent: Array<{ method: string; url: string; body: unknown }> = []
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      if (method !== 'GET') sent.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : undefined })
      if (method === 'POST' && fail) return Promise.resolve(new Response(JSON.stringify({ error: fail }), { status: 400 }))
      const body = url.endsWith('/schedules') ? { schedules } : method === 'POST' ? { scan: run({ findings: [finding('RDP', 'high')] }) } : { scans }
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
  const who: Principal = { id: 'x', email: 'x@example.org', display_name: 'X', role: 'operator', auth_provider: 'local_demo', permissions }
  render(<ScannersPage principal={who} />)
  return sent
}

describe('Scans', () => {
  it('puts the target with the most serious problems first, and says what changed', async () => {
    show([
      run({ target: 'fine.agency.gov.au' }),
      run({ target: 'bad.agency.gov.au', findings: [finding('Old TLS', 'medium'), finding('RDP', 'high')], diff: { new_findings: [finding('RDP', 'high')], resolved_findings: [finding('Telnet', 'high')], unchanged_count: 1 } }),
    ])
    const [first, second] = await screen.findAllByTestId('scan-target')
    expect(first).toHaveTextContent('bad.agency.gov.au')
    expect(first).toHaveTextContent('1 high, 1 medium')
    expect(first).toHaveTextContent('Scanned 3 hours ago. Since the scan before: 1 new, 1 fixed.')
    expect(second).toHaveTextContent('No problems found')

    fireEvent.click(within(first).getByRole('button', { name: 'Show results for bad.agency.gov.au' }))
    expect(within(first).getAllByRole('heading', { level: 5 }).map((h) => h.textContent)).toEqual(['RDPNew since the scan before', 'Old TLS'])
    expect(first).toHaveTextContent('Fixed since the scan beforeTelnet')
  })

  it('does not let a failed or partial scan look like good news', async () => {
    show(
      [run({ summary: { ports_open: [], ports_checked: 20, not_checked: ['dns_email'] }, findings: [finding('No DMARC', 'high', { category: 'dns_email', metadata: { last_seen: '2026-12-20T00:00:00Z' } })] })],
      [{ id: 's', scan_type: 'external', target: 'portal.agency.gov.au', interval_hours: 24, enabled: true, last_error: 'DNS has no address for portal.agency.gov.au', next_run_at: '2026-12-27T00:00:00Z' }],
    )
    const card = await screen.findByTestId('scan-target')
    expect(card).toHaveTextContent('The last try did not work: DNS has no address for portal.agency.gov.au.')
    fireEvent.click(within(card).getByRole('button', { name: /Show results/ }))
    expect(card).toHaveTextContent('Numbat could not check its email records this time.')
    expect(card).toHaveTextContent('It could not be checked this time.')
    expect(card).toHaveTextContent('No port answered (20 checked).')
  })

  it('scans once and then keeps scanning, in one step', async () => {
    const sent = show([])
    fireEvent.click(await screen.findByRole('button', { name: 'New scan' }))
    fireEvent.click(screen.getByLabelText('A website'))
    fireEvent.change(screen.getByLabelText('Address'), { target: { value: ' www.agency.gov.au ' } })
    fireEvent.change(screen.getByLabelText('Repeat'), { target: { value: '24' } })
    fireEvent.click(screen.getByRole('button', { name: 'Scan' }))
    expect(await screen.findByText('Scanned portal.agency.gov.au. Found 1 high.')).toBeInTheDocument()
    expect(sent.map((s) => s.url)).toEqual(['/api/v1/scans/owasp', '/api/v1/scans/schedules'])
    expect(sent[0].body).toEqual({ target: 'www.agency.gov.au' })
    expect(sent[1].body).toMatchObject({ scan_type: 'owasp', interval_hours: 24, enabled: true })
  })

  it('keeps the form open and says why when a scan cannot run', async () => {
    const sent = show([], [], undefined, 'DNS has no address for typo.example')
    fireEvent.click(await screen.findByRole('button', { name: 'New scan' }))
    fireEvent.change(screen.getByLabelText('Name or address'), { target: { value: 'typo.example' } })
    fireEvent.click(screen.getByRole('button', { name: 'Scan' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('DNS has no address for typo.example.')
    expect(screen.getByLabelText('Name or address')).toHaveValue('typo.example')
    expect(sent).toHaveLength(1)
  })

  it('groups a network by machine, and does not offer to repeat a scan only a collector can do', async () => {
    show([
      run({
        scan_type: 'lan', target: '10.0.0.0/24', collector_name: 'cbr-lan-01', summary: { hosts_answered: 2, hosts_checked: 254 },
        findings: [finding('Telnet is on', 'high', { host: '10.0.0.50' }), finding('It offers SSH', 'info', { host: '10.0.0.9' })],
        machines: [{ host: '10.0.0.50', enrolled: false }, { host: '10.0.0.9', enrolled: true, hostname: 'FIN-01' }],
      }),
    ])
    const card = await screen.findByTestId('scan-target')
    expect(card).toHaveTextContent('1 high, 1 machine nobody has enrolled')
    expect(card).toHaveTextContent('by the collector cbr-lan-01')
    expect(within(card).queryByRole('button', { name: /Scan (again|now)/ })).not.toBeInTheDocument()
    fireEvent.click(within(card).getByRole('button', { name: /Show results/ }))
    expect(within(card).getAllByRole('heading', { level: 4 }).map((h) => h.textContent)).toEqual(['10.0.0.50', 'FIN-01 (10.0.0.9)'])
  })

  it('shows a viewer the results without the controls', async () => {
    show([run({ findings: [finding('RDP', 'high')] })], [], ['scans:read'])
    fireEvent.click(await screen.findByRole('button', { name: /Show results/ }))
    expect(screen.queryByRole('button', { name: /Scan/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument()
    await waitFor(() => expect(screen.getByText('Why RDP')).toBeInTheDocument())
  })
})
