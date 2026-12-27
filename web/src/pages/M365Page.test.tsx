import { fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { M365Data } from '../lib/api'
import type { M365Snapshot, Principal } from '../lib/types'
import { M365Page } from './M365Page'

type M365Finding = M365Snapshot['findings'][number]

afterEach(() => vi.unstubAllGlobals())

const finding = (id: string, status: M365Finding['status'], severity: string): M365Finding => ({
  check_id: id, domain: 'Entra ID', severity, status, title: `Check ${id}`, current_value: `Now ${id}.`, expected: '', remediation: `Do ${id}.`, frameworks: [],
} as M365Finding)

const ok = { status: 'ok' as const }
const snapshot = (over: Partial<M365Snapshot> = {}): M365Snapshot => ({
  coverage: { secure_score: ok, intune: ok, conditional_access: ok, mfa_registration: ok, privileged_roles: ok, email_authentication: ok, exchange_protection: ok, defender: ok, app_credentials: ok },
  tenant_id: 't', tenant_name: 'Example Agency', primary_domain: 'example.org', mode: 'live_graph', synced_at: '2026-12-26T00:00:00Z', secure_score_current: 1, secure_score_max: 2, secure_score_pct: 50,
  intune: { total_devices: 2, compliant_count: 1, non_compliant_count: 1, encrypted_count: 1, compliance_pct: 50, devices: [] },
  defender: { exposure_score: 0, device_secure_score: 0, onboarded_devices: 0, active_alerts: 0, vulnerabilities: [] },
  entra_mfa: {
    total_users: 3, mfa_registered_count: 2, phishing_resistant_count: 1, legacy_sms_voice_only_count: 0, admins_without_prmfa_count: 1, mfa_coverage_pct: 66, phishing_resistant_pct: 33,
    users: [
      { user_principal_name: 'a@example.org', display_name: 'Ada Admin', is_admin: true, is_mfa_registered: true, is_phishing_resistant: false, methods: ['microsoftAuthenticatorPush'] },
      { user_principal_name: 'n@example.org', display_name: 'Nic NoMFA', is_admin: false, is_mfa_registered: false, is_phishing_resistant: false, methods: [] },
      { user_principal_name: 'p@example.org', display_name: 'Pat Push', is_admin: false, is_mfa_registered: true, is_phishing_resistant: false, methods: ['microsoftAuthenticatorPush'] },
    ],
  },
  conditional_access: { total_policies: 0, enabled_count: 0, report_only_count: 0, legacy_auth_blocked: false, admin_mfa_enforced: false, phishing_resistant_admins: false, compliant_device_enforced: false, policies: [] },
  privileged_identity: { pim_enabled: true, total_global_admins: 1, permanent_global_admins: 1, eligible_pim_assignments: 0, active_privileged_accounts: 1, assignments: [] },
  exchange_email: { safe_links_enabled: true, safe_attachments_enabled: false, audit_logging_enabled: true, domains: [] },
  service_principals: [],
  findings: [finding('m', 'fail', 'medium'), finding('p', 'pass', 'high'), finding('c', 'fail', 'critical'), finding('u', 'not_assessed', 'high')],
  ...over,
} as M365Snapshot)

function show(snap: M365Snapshot, permissions: string[] = ['m365:read']) {
  const data: M365Data = { snapshot: snap, intune_correlation: [], defender_correlation: [] }
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      const body = url.endsWith('/ca-templates') ? { templates: [] } : url.endsWith('/kql') ? { queries: [] } : data
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
    }),
  )
  const who: Principal = { id: 'x', email: 'x@example.org', display_name: 'X', role: 'viewer', auth_provider: 'local_demo', permissions }
  render(<M365Page principal={who} />)
}

describe('M365Page', () => {
  it('puts what is wrong first, and does not count what it could not check', async () => {
    show(snapshot())
    expect(await screen.findByRole('heading', { name: '2 of 3 checks need attention' })).toBeInTheDocument()
    const failed = screen.getAllByTestId('failed-check')
    expect(failed.map((f) => within(f).getByText(/^Check/).textContent)).toEqual(['Check c', 'Check m'])
    expect(screen.getByText('1 check passes')).toBeInTheDocument()
    expect(screen.queryByText('Check u')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Read Microsoft 365 again' })).not.toBeInTheDocument()
  })

  it('lists the people to help first, and leaves out those who can wait', async () => {
    show(snapshot())
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('row', { name: /Ada Admin.*Authenticator push.*Administrator/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Nic NoMFA.*Password only.*No MFA/ })).toBeInTheDocument()
    expect(screen.queryByText('Pat Push')).not.toBeInTheDocument()
  })

  it('says when an area was not read, instead of showing it as empty', async () => {
    const snap = snapshot()
    show({ ...snap, coverage: { ...snap.coverage, privileged_roles: { status: 'no_permission', detail: 'Grant RoleManagement.Read.Directory.' }, email_authentication: { status: 'failed', detail: 'DNS did not answer.' } } as M365Snapshot['coverage'] })
    expect(await screen.findByRole('heading', { name: 'What Numbat could not read' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Numbat could not read this\. Grant RoleManagement\.Read\.Directory\./)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('tab', { name: 'Email' }))
    expect(screen.getByText(/DNS did not answer\./)).toBeInTheDocument()
    expect(screen.getByText('off')).toHaveClass('text-critical')
  })
})
