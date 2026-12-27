import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CompliancePage } from './CompliancePage'
import { IntunePage } from './IntunePage'
import { ReportsPage } from './ReportsPage'
import { SettingsPage } from './SettingsPage'
import type { AuthConfig, Principal } from '../lib/types'

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('Governance, Compliance, Reports & Alerting Pages', () => {
  it('renders CompliancePage ASD Essential Eight matrix and switches frameworks', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              organisation_name: 'Southern Cross Civic Services',
              generated_at: new Date().toISOString(),
              essential_eight_overall_ml: 'ML1',
              essential_eight_matrix: [
                {
                  code: 'P1',
                  name: 'Patch Applications',
                  achieved_ml: 'ML1',
                  target_ml: 'ML2',
                  ml1_met: true,
                  ml2_met: false,
                  ml3_met: false,
                  levels: ['met', 'gap', 'unconfirmed'],
                  evidence_summary: '48h extreme SLA monitored',
                  next_action: 'Patch 7-Zip across pilot ring',
                  requirements: [
                    { control: 'ISM-1690', from_level: 1, to_level: 3, statement: 'Patched within two weeks.', status: 'pass', evidence: 'All patched', source: 'Live evidence' },
                    { control: 'ISM-1515', from_level: 1, to_level: 3, statement: 'Restores are tested.', status: 'not_assessed', evidence: 'Someone has to attest to it.', source: 'Needs attestation' },
                  ],
                },
              ],
              frameworks: [
                {
                  framework_id: 'essential-eight',
                  name: 'ASD Essential Eight',
                  publisher: 'ASD ACSC',
                  version: 'Nov 2023',
                  result: '0 of 8 strategies meet Level 2',
                  coverage: 'Numbat checks all 8 strategies',
                  passing: 6,
                  partial: 1,
                  failing: 1,
                  not_assessed: 0,
                  total: 8,
                  summary: 'Australian cyber baseline',
                  controls: [
                    {
                      control_id: 'E8-P1',
                      title: 'Patch Applications within 48 hours',
                      status: 'partial',
                      evidence: '2 KEV findings open',
                      remediation: 'Run Winget Auto-Heal',
                      source: 'numbat-vuln',
                    },
                  ],
                },
                {
                  framework_id: 'australian-ism',
                  name: 'Australian ISM',
                  publisher: 'ASD ACSC',
                  version: '2025',
                  result: '4 of 7 checks pass',
                  coverage: 'Numbat checks 7 controls, a small part of the manual',
                  passing: 4,
                  partial: 0,
                  failing: 1,
                  not_assessed: 2,
                  total: 7,
                  summary: 'Information Security Manual',
                  controls: [
                    {
                      control_id: 'ISM-1962',
                      title: 'Disable SMBv1 across endpoints',
                      status: 'pass',
                      evidence: 'All endpoints hardened',
                      remediation: 'Maintain policy',
                      source: 'numbat-agent',
                    },
                  ],
                },
              ],
              attack_paths: [],
              executive_narrative: 'Summary',
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          ),
        ),
      ),
    )

    render(<CompliancePage canAttest />)
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Essential Eight: Maturity Level 1' })).toBeInTheDocument()
    })
    expect(screen.getByText(/0 of 8 strategies meet Level 2/)).toBeInTheDocument()

    // Open a strategy: live evidence cannot be overridden, and an empty statement cannot be saved.
    fireEvent.click(screen.getByRole('button', { name: 'Patch Applications' }))
    expect(screen.getByLabelText('Attest to ISM-1690')).toBeDisabled()
    fireEvent.click(screen.getByLabelText('Attest to ISM-1515'))
    expect(screen.getByRole('button', { name: 'Save attestation' })).toBeDisabled()
    fireEvent.change(screen.getByLabelText('How you know'), { target: { value: 'Restored the finance system on 20 December' } })
    expect(screen.getByRole('button', { name: 'Save attestation' })).toBeEnabled()

    // Other frameworks are counted, never given a percentage that would read as a score for the whole framework.
    fireEvent.click(screen.getByRole('tab', { name: 'Other frameworks' }))
    expect(screen.getByRole('button', { name: /Australian ISM.*4 of 7 checks pass.*small part/ })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.queryByText(/\d%/)).not.toBeInTheDocument()
    expect(screen.getByText('ISM-1962')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Show controls that are'), { target: { value: 'fail' } })
    expect(screen.getByText('No controls match.')).toBeInTheDocument()
  })

  it('makes reports, and says which checksum the audit log holds', async () => {
    const calls: Array<[string, Record<string, unknown>]> = []
    let fail = false
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string, init: RequestInit) => {
        calls.push([url, JSON.parse(String(init.body)) as Record<string, unknown>])
        return Promise.resolve(
          fail
            ? new Response(JSON.stringify({ error: 'the report could not be made: attack paths: disk full' }), { status: 500 })
            : new Response('<h1>Report</h1>', {
                status: 200,
                headers: { 'Content-Disposition': 'attachment; filename="numbat-report.html"', 'X-Numbat-SHA256': 'ab12' },
              }),
        )
      }),
    )
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    Blob.prototype.text ??= () => Promise.resolve('<h1>Report</h1>') // Every browser has this. jsdom does not.

    render(<ReportsPage canReadAudit />)
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    expect(await screen.findByTitle('Report preview')).toHaveAttribute('sandbox', '')

    fireEvent.click(screen.getByLabelText('Endpoints'))
    fireEvent.click(screen.getByRole('button', { name: 'Web page (HTML)' }))
    expect(await screen.findByText('ab12')).toBeInTheDocument()
    expect(calls[1][0]).toBe('/api/v1/reports?format=html')
    expect(calls[1][1]).toMatchObject({ audience: 'board', include_device_matrix: false, include_m365: true })

    fail = true
    fireEvent.click(screen.getByRole('button', { name: 'Download evidence pack' }))
    expect(await screen.findByText('The report could not be made: attack paths: disk full.')).toBeInTheDocument()
    expect(calls[2][1]).toMatchObject({ audience: 'technical' })
  })

  it('groups settings into tabs, and asks before replacing the signing key', async () => {
    // jsdom has no modal dialogs.
    HTMLDialogElement.prototype.showModal = function () { this.open = true }
    HTMLDialogElement.prototype.close = function () { this.open = false }
    const posts: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        if (init?.method === 'POST') posts.push(url)
        const reply = (value: unknown) => Promise.resolve(new Response(JSON.stringify(value), { status: 200, headers: { 'Content-Type': 'application/json' } }))
        if (url.endsWith('/settings/health')) {
          return reply({ checks: [
            { id: 'backups', title: 'Backups', status: 'fail', detail: 'The last one failed.', action: 'Check the log.' },
            { id: 'audit-log', title: 'Audit log', status: 'pass', detail: 'Intact.' },
          ] })
        }
        if (url.endsWith('/database-backups')) return reply({ folder: '/data/backups', keep: 14, backups: [{ path: '/data/backups/a.db', made_at: '2026-12-26T02:00:00Z', size_kib: 40960 }] })
        if (url.endsWith('/settings/compare')) return reply({ exported_at: '2026-12-01T00:00:00Z', exported_by: 'a@example.org', changes: [{ section: 'Alert channels', added: 1, removed: 2, changed: 0 }] })
        if (url.includes('/alerts')) return reply({ channels: [{ id: 'ch-1', provider: 'teams', name: 'Security team', endpoint: 'https://...', event_types: [], enabled: true }], events: [] })
        if (url.includes('/auth/')) return reply({ sessions: [], tokens: [], current: '' })
        return reply({ organisation_name: 'Southern Cross Civic Services', deployment_region: 'Australia East', signing_public_key_b64: 'AAAABBBB', connections: [] })
      }),
    )
    const people = [
      { id: 'demo-admin', email: 'a@example.org', display_name: 'Ada', role: 'admin' as const, title: 'Admin' },
      { id: 'demo-viewer', email: 'v@example.org', display_name: 'Vic', role: 'viewer' as const, title: 'Viewer' },
    ]
    const config: AuthConfig = { local_demo_auth_enabled: true, entra_oidc_enabled: false, entra_tenant_id: '', role_matrix: { admin: ['settings:manage', 'audit:read'] }, demo_personas: people }
    const admin: Principal = { id: 'a', email: 'a@example.org', display_name: 'Ada', role: 'admin', auth_provider: 'local_demo', permissions: ['settings:manage', 'audit:read'] }
    const { unmount } = render(<SettingsPage principal={admin} authConfig={config} onSwitchPersona={async () => {}} />)

    expect(await screen.findByText('40 MB')).toBeInTheDocument()
    fireEvent.click(await screen.findByRole('button', { name: 'Replace the key' }))
    const dialog = screen.getByRole('dialog', { name: 'Replace the key that signs fixes?' })
    expect(posts).toHaveLength(0)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Replace the key' }))
    expect(await screen.findByText(/The key was replaced/)).toBeInTheDocument()
    expect(posts).toEqual(['/api/v1/settings/rotate-signing-key'])

    const copy = new File(['{}'], 'copy.json', { type: 'application/json' })
    copy.text = () => Promise.resolve('{}')
    fireEvent.change(screen.getByLabelText('Compare with an earlier copy'), { target: { files: [copy] } })
    expect(await screen.findByText('Alert channels: 1 added, 2 removed')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('tab', { name: 'Health' }))
    expect(await screen.findByText('1 thing to look at')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'Alerts' }))
    expect(await screen.findByText('Security team')).toBeInTheDocument()
    unmount()

    render(<SettingsPage principal={{ ...admin, email: 'v@example.org', role: 'viewer', permissions: [] }} authConfig={config} onSwitchPersona={async () => {}} />)
    expect(await screen.findByText('Key that signs fixes')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Replace the key' })).not.toBeInTheDocument()
    expect(screen.queryByText('Database backups')).not.toBeInTheDocument()
    expect(screen.getAllByRole('tab').map((t) => t.textContent)).toEqual(['This server', 'Access'])
  })

  it('makes install scripts, and only makes a token when the address will work', async () => {
    const calls: string[] = []
    let agents: unknown[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input)
        const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {}
        if (init?.method === 'POST') calls.push(`${url} ${String(body.server_url ?? body.name)}`)
        const reply = (status: number, value: unknown) => Promise.resolve(new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } }))
        if (url.endsWith('/intune/bundle')) {
          return body.server_url === 'https://10.0.0.1'
            ? reply(200, { files: [{ filename: 'install-linux.sh', platform: 'linux', description: 'Installs the agent', content: `TOKEN=${String(body.enrolment_token)}` }] })
            : reply(400, { error: 'other endpoints cannot reach that address' })
        }
        if (url.endsWith('/intune/tokens')) return reply(200, init?.method === 'POST' ? { plaintext_token: 'nbt_enrol_secret', token: {} } : { tokens: [] })
        if (url.endsWith('/intune/binaries')) return reply(200, { binaries: agents })
        return reply(200, { packs: [] })
      }),
    )

    const { unmount } = render(<IntunePage />)
    expect(await screen.findByText(/This server has no agent to install/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Create install scripts' })).toBeDisabled()
    // The page was opened at http://localhost, which is no use to another endpoint.
    expect(screen.getByLabelText('Address endpoints use to reach Numbat')).toHaveValue('')
    unmount()

    agents = [{ filename: 'numbat-agent-linux-amd64', os: 'linux', arch: 'amd64', sha256: 'ab12', download_path: '/downloads/numbat-agent-linux-amd64' }]
    render(<IntunePage />)
    expect(await screen.findByText('ab12')).toBeInTheDocument()
    const address = screen.getByLabelText('Address endpoints use to reach Numbat')
    fireEvent.change(address, { target: { value: 'https://localhost' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create install scripts' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Other endpoints cannot reach that address.')
    expect(calls.filter((c) => c.includes('/tokens'))).toHaveLength(0)

    fireEvent.change(address, { target: { value: 'https://10.0.0.1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create install scripts' }))
    fireEvent.click(await screen.findByRole('tab', { name: 'Linux' }))
    expect(screen.getByText('TOKEN=nbt_enrol_secret')).toBeInTheDocument()
    expect(screen.getByText(/sudo \/usr\/local\/bin\/numbat-agent --self-check/)).toBeInTheDocument()
  })
})
