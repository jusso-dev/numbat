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
  const fetched = vi.fn((input: RequestInfo | URL) => {
    const url = String(input)
    if (url.includes('format=checks-csv')) {
      return Promise.resolve(new Response('check_id,category\n', { status: 200, headers: { 'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="numbat-m365-checks.csv"' } }))
    }
    const body = url.endsWith('/ca-templates') ? { templates: [] } : url.endsWith('/kql') ? { queries: [] } : data
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }))
  })
  vi.stubGlobal('fetch', fetched)
  const who: Principal = { id: 'x', email: 'x@example.org', display_name: 'X', role: 'viewer', auth_provider: 'local_demo', permissions }
  render(<M365Page principal={who} />)
  return fetched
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

  it('shows Unknown secret age and appends long secret lifetimes for privileged apps', async () => {
    const snap = snapshot({
      service_principals: [
        {
          app_id: 'app-unknown',
          display_name: 'Legacy Sync',
          credential_type: 'client_secret',
          secret_age_days: 0,
          secret_age_unknown: true,
          high_privilege_permissions: ['RoleManagement.ReadWrite.Directory'],
          tier0_escalation: true,
          owner_email: 'ops@example.org',
          risk_summary: 'Unknown start date.',
        },
        {
          app_id: 'app-long',
          display_name: 'Long Secret App',
          credential_type: 'client_secret',
          secret_age_days: 200,
          max_secret_lifetime_days: 730,
          high_privilege_permissions: ['Application.ReadWrite.All'],
          tier0_escalation: true,
          owner_email: '',
          risk_summary: 'Long lifetime.',
        },
        {
          app_id: 'app-both',
          display_name: 'Unknown Long App',
          credential_type: 'client_secret',
          secret_age_days: 0,
          secret_age_unknown: true,
          max_secret_lifetime_days: 500,
          high_privilege_permissions: ['Directory.ReadWrite.All'],
          tier0_escalation: false,
          owner_email: 'sec@example.org',
          risk_summary: 'Missing start date and long lifetime.',
        },
        {
          app_id: 'app-boundary',
          display_name: 'One Year App',
          credential_type: 'client_secret',
          secret_age_days: 90,
          max_secret_lifetime_days: 365,
          high_privilege_permissions: ['User.ReadWrite.All'],
          tier0_escalation: false,
          owner_email: 'it@example.org',
          risk_summary: 'Within limit.',
        },
      ],
    })
    show(snap)
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    const unknownRow = screen.getByRole('row', { name: /Legacy Sync/ })
    expect(within(unknownRow).getByRole('cell', { name: 'Unknown' })).toBeInTheDocument()
    expect(within(unknownRow).queryByText('0 days')).not.toBeInTheDocument()

    const longRow = screen.getByRole('row', { name: /Long Secret App/ })
    expect(within(longRow).getByRole('cell', { name: '200 days (lifetime 730 days)' })).toBeInTheDocument()

    const bothRow = screen.getByRole('row', { name: /Unknown Long App/ })
    expect(within(bothRow).getByRole('cell', { name: 'Unknown (lifetime 500 days)' })).toBeInTheDocument()

    const boundaryRow = screen.getByRole('row', { name: /One Year App/ })
    expect(within(boundaryRow).getByRole('cell', { name: '90 days' })).toBeInTheDocument()
    expect(within(boundaryRow).queryByText(/lifetime/)).not.toBeInTheDocument()
  })

  it('shows certificate-authenticated apps alongside secrets and excludes managed identities', async () => {
    const snap = snapshot({
      service_principals: [
        {
          app_id: 'app-dual',
          display_name: 'Dual Cred Sync',
          credential_type: 'client_secret',
          secret_age_days: 120,
          max_secret_lifetime_days: 730,
          high_privilege_permissions: ['Application.ReadWrite.All'],
          tier0_escalation: true,
          owner_email: 'ops@example.org',
          risk_summary: 'Secret credential.',
        },
        {
          app_id: 'app-dual',
          display_name: 'Dual Cred Sync',
          credential_type: 'certificate',
          secret_age_days: 400,
          max_secret_lifetime_days: 730,
          high_privilege_permissions: ['Application.ReadWrite.All'],
          tier0_escalation: true,
          owner_email: 'ops@example.org',
          risk_summary: 'Certificate credential.',
        },
        {
          app_id: 'app-cert-only',
          display_name: 'Payroll Cert App',
          credential_type: 'certificate',
          secret_age_days: 45,
          high_privilege_permissions: ['Directory.ReadWrite.All'],
          tier0_escalation: false,
          owner_email: 'payroll@example.org',
          risk_summary: 'Certificate only.',
        },
        {
          app_id: 'app-mi',
          display_name: 'Managed Collector',
          credential_type: 'managed_identity',
          secret_age_days: 0,
          high_privilege_permissions: ['Policy.Read.All'],
          tier0_escalation: false,
          owner_email: 'sec@example.org',
          risk_summary: 'Managed identity.',
        },
      ],
    })
    show(snap)
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('heading', { name: 'Apps with secrets or certificates' })).toBeInTheDocument()
    const dualRows = screen.getAllByRole('row', { name: /Dual Cred Sync/ })
    expect(dualRows).toHaveLength(2)
    expect(within(dualRows[0]).getByRole('cell', { name: 'Client secret' })).toBeInTheDocument()
    expect(within(dualRows[0]).getByRole('cell', { name: '120 days (lifetime 730 days)' })).toBeInTheDocument()
    expect(within(dualRows[1]).getByRole('cell', { name: 'Certificate' })).toBeInTheDocument()
    expect(within(dualRows[1]).getByRole('cell', { name: '400 days (lifetime 730 days)' })).toBeInTheDocument()

    const certRow = screen.getByRole('row', { name: /Payroll Cert App/ })
    expect(within(certRow).getByRole('cell', { name: 'Certificate' })).toBeInTheDocument()
    expect(within(certRow).getByRole('cell', { name: '45 days' })).toBeInTheDocument()
    expect(screen.queryByText('Managed Collector')).not.toBeInTheDocument()
  })

  it('surfaces Entra ID authorisation policy and SMS/Voice authentication methods', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        allowed_to_create_apps: true,
        permission_grant_policies_known: true,
        permission_grant_policies_assigned: ['ManagePermissionGrantsForSelf.microsoft-user-default-legacy'],
        guest_user_role_id: '2af84b1e-32c8-42b7-82bc-daa82404023b',
        allow_invites_from: 'adminsAndGuestInviters',
      },
      auth_methods: {
        configured_methods_found: 2,
        sms_enabled_all_users: true,
        sms_excluded_groups: 1,
        voice_enabled_all_users: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('heading', { name: 'Tenant policies and sign-in methods' })).toBeInTheDocument()

    const appRegRow = screen.getByRole('row', { name: /Users can register apps/ })
    expect(within(appRegRow).getByText('Allowed')).toHaveClass('text-critical')

    const consentRow = screen.getByRole('row', { name: /User consent policy/ })
    expect(within(consentRow).getByText(/Legacy policy allows unverified apps/)).toHaveClass('text-critical')

    expect(screen.getByRole('row', { name: /Guest user role.*Restricted Guest User/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest invitations.*Admins and guest inviters/ })).toBeInTheDocument()

    const smsRow = screen.getByRole('row', { name: /SMS/ })
    expect(within(smsRow).getByText('Enabled for all users (1 group excluded)')).toHaveClass('text-critical')

    expect(screen.getByRole('row', { name: /Voice.*Not enabled for all users/ })).toBeInTheDocument()
  })

  it('shows Not reported for missing or unrecognised tenant policy and sign-in method fields', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        permission_grant_policies_known: false,
        permission_grant_policies_assigned: [],
        guest_user_role_id: '00000000-0000-0000-0000-000000000000',
        allow_invites_from: 'customInviteMode',
      },
      auth_methods: {
        configured_methods_found: 0,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('row', { name: /Users can register apps.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /User consent policy.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest user role.*Unrecognised \(00000000-0000-0000-0000-000000000000\)/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest invitations.*Unrecognised \(customInviteMode\)/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /SMS.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Voice.*Not reported/ })).toBeInTheDocument()
    expect(screen.queryByText('Not enabled for all users')).not.toBeInTheDocument()
    expect(screen.queryByText(/Disabled \(admin consent required\)/)).not.toBeInTheDocument()
  })

  it('treats missing policy arrays and custom consent policies without claiming they are safe', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        allowed_to_create_apps: false,
        permission_grant_policies_known: true,
        permission_grant_policies_assigned: ['ManagePermissionGrantsForSelf.custom-policy'],
        guest_user_role_id: 'a0b1b346-4d3e-4e8b-98f8-753987be4970',
        allow_invites_from: 'everyone',
      },
      auth_methods: {
        configured_methods_found: 2,
        voice_enabled_all_users: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('row', { name: /Users can register apps.*Blocked/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /User consent policy.*Custom or unrecognised \(ManagePermissionGrantsForSelf\.custom-policy\)/ })).toBeInTheDocument()
    const guestRoleRow = screen.getByRole('row', { name: /Guest user role/ })
    expect(within(guestRoleRow).getByText('User (same as members)')).toHaveClass('text-critical')
    const invitesRow = screen.getByRole('row', { name: /Guest invitations/ })
    expect(within(invitesRow).getByText('Everyone, including guests')).toHaveClass('text-critical')
    expect(screen.getByRole('row', { name: /SMS.*Not reported/ })).toBeInTheDocument()
    const voiceRow = screen.getByRole('row', { name: /Voice/ })
    expect(within(voiceRow).getByText('Enabled for all users')).toHaveClass('text-critical')
  })

  it('shows Not reported when permission_grant_policies_assigned is omitted even if known is true', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        permission_grant_policies_known: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('row', { name: /User consent policy.*Not reported/ })).toBeInTheDocument()
    expect(screen.queryByText(/Disabled \(admin consent required\)/)).not.toBeInTheDocument()
  })

  it('shows Not reported for all tenant policy rows when entra_policy is omitted and Disabled when known array is empty', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('row', { name: /Users can register apps.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /User consent policy.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest user role.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest invitations.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /SMS.*Not reported/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Voice.*Not reported/ })).toBeInTheDocument()
  })

  it('shows user consent as disabled only when permission_grant_policies_known is true and list is empty', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        allowed_to_create_apps: false,
        permission_grant_policies_known: true,
        permission_grant_policies_assigned: [],
        guest_user_role_id: '2af84b1e-32c8-42b7-82bc-daa82404023b',
        allow_invites_from: 'none',
      },
      auth_methods: {
        configured_methods_found: 2,
        sms_enabled_all_users: false,
        voice_enabled_all_users: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByRole('row', { name: /User consent policy.*Disabled \(admin consent required\)/ })).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Guest invitations.*Nobody \(invitations disabled\)/ })).toBeInTheDocument()
  })

  it('shows NotRead fallbacks when tenant policies and authentication methods were not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        entra_policies: { status: 'no_permission', detail: 'Grant Policy.Read.All.' },
        authentication_methods: { status: 'failed', detail: 'Auth methods endpoint timed out.' },
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))

    expect(screen.getByText(/Numbat could not read this\. Grant Policy\.Read\.All\./)).toBeInTheDocument()
    expect(screen.getByText(/Numbat could not read this\. Auth methods endpoint timed out\./)).toBeInTheDocument()
    expect(screen.queryByText('Users can register apps')).not.toBeInTheDocument()
    expect(screen.queryByText('Not enabled for all users')).not.toBeInTheDocument()
  })

  it('shows Defender sensor health, active alerts, and Device Secure Score when covered', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        defender: ok,
        defender_sensors: ok,
        defender_alerts: ok,
      },
      defender: {
        exposure_score: 20,
        device_secure_score: 74,
        onboarded_devices: 12,
        impaired_sensors: 2,
        inactive_sensors: 1,
        unknown_sensors: 3,
        unknown_onboarding_devices: 4,
        active_alerts: 5,
        unknown_severity_alerts: 6,
        vulnerabilities: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))

    expect(screen.getByRole('heading', { name: 'Defender sensor health and alerts' })).toBeInTheDocument()
    expect(screen.getByText('Defender Secure Score for Devices is 74.')).toBeInTheDocument()
    expect(screen.getByRole('row', { name: /Onboarded devices\s+12/ })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Impaired sensors/ })).getByText('2')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Inactive sensors/ })).getByText('1')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unknown sensor health/ })).getByText('3')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Unknown onboarding status/ })).getByText('4')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Active High or Critical alerts/ })).getByText('5')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unresolved alerts with unknown severity/ })).getByText('6')).toHaveClass('text-warning')
  })

  it('shows NotRead fallbacks for unread Defender sensor health and alerts and hides unread score', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        defender: { status: 'no_permission', detail: 'Defender is not enabled.' },
        defender_sensors: { status: 'no_permission', detail: 'Grant Machine.Read.All.' },
        defender_alerts: { status: 'no_permission', detail: 'Grant Alert.Read.All.' },
      },
      defender: {
        exposure_score: 0,
        device_secure_score: 88,
        onboarded_devices: 0,
        active_alerts: 0,
        vulnerabilities: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))

    expect(screen.getByText(/Numbat could not read this\. Grant Machine\.Read\.All\./)).toBeInTheDocument()
    expect(screen.getByText(/Numbat could not read this\. Grant Alert\.Read\.All\./)).toBeInTheDocument()
    expect(screen.queryByText(/Defender Secure Score for Devices/)).not.toBeInTheDocument()
    expect(screen.queryByText('Onboarded devices')).not.toBeInTheDocument()
    expect(screen.queryByText('Active High or Critical alerts')).not.toBeInTheDocument()
  })

  it('hides Device Secure Score when it is zero and flags zero onboarded devices when none are unknown', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        defender: ok,
        defender_sensors: ok,
        defender_alerts: ok,
      },
      defender: {
        exposure_score: 0,
        device_secure_score: 0,
        onboarded_devices: 0,
        active_alerts: 0,
        vulnerabilities: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))

    expect(screen.queryByText(/Defender Secure Score for Devices/)).not.toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Onboarded devices/ })).getByText('0')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Impaired sensors/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Active High or Critical alerts/ })).getByText('0')).not.toHaveClass('text-critical')
  })

  it('shows SharePoint and OneDrive settings when covered, including critical and safe states', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: {
        sharing_capability: 'externalUserAndGuestSharing',
        resharing_by_external_users: true,
        legacy_auth_protocols_enabled: false,
        idle_session_sign_out_enabled: true,
        idle_session_sign_out_after_seconds: 3600,
        unmanaged_sync_app_restricted: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))

    expect(screen.getByRole('heading', { name: 'SharePoint and OneDrive sharing' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /External sharing level/ })).getByText(/Anyone links enabled/)).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Guests can reshare/ })).getByText('Allowed')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Legacy authentication protocols/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Idle session sign-out/ })).getByText('Enabled (1 hour)')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unmanaged device sync/ })).getByText('Restricted to domain-joined devices')).not.toHaveClass('text-critical')
  })

  it('flags SharePoint idle sign-out over 3 hours and unmanaged device sync allowed', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: {
        idle_session_sign_out_enabled: true,
        idle_session_sign_out_after_seconds: 14400,
        unmanaged_sync_app_restricted: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Idle session sign-out/ })).getByText('Enabled (4 hours)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unmanaged device sync/ })).getByText('Allowed on unmanaged devices')).toHaveClass('text-critical')
  })

  it('flags SharePoint idle sign-out disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { idle_session_sign_out_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Idle session sign-out/ })).getByText('Disabled')).toHaveClass('text-critical')
  })

  it('warns when SharePoint idle sign-out is enabled without a timeout', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { idle_session_sign_out_enabled: true, idle_session_sign_out_after_seconds: 0 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Idle session sign-out/ })).getByText('Enabled (timeout not reported)')).toHaveClass('text-warning')
  })

  it('shows NotRead when SharePoint settings could not be read and Not reported or Unrecognised when missing or unknown', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: { status: 'no_permission', detail: 'Grant SharePointTenantSettings.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(screen.getByText(/Numbat could not read this\. Grant SharePointTenantSettings\.Read\.All\./)).toBeInTheDocument()
    expect(screen.queryByText('External sharing level')).not.toBeInTheDocument()
  })

  it('renders Not reported and Unrecognised for missing or unknown SharePoint values', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { sharing_capability: 'futureMode' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /External sharing level/ })).getByText('Unrecognised (futureMode)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Guests can reshare/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Legacy authentication protocols/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Idle session sign-out/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Unmanaged device sync/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Cross-tenant B2B access as blocked when targeting AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, b2b_inbound_users_access_type: 'blocked', b2b_inbound_all_users_target: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText('Blocked for unlisted external organisations')).not.toHaveClass('text-critical')
  })

  it('flags Cross-tenant B2B access when using the Microsoft service default', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText(/Microsoft service default/)).toHaveClass('text-critical')
  })

  it('shows NotRead when Cross-tenant B2B access was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: { status: 'no_permission', detail: 'Grant Policy.Read.All for cross-tenant.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for cross-tenant\./)).toBeInTheDocument()
  })

  it('shows Unrecognised and Not reported for unknown or missing Cross-tenant B2B access values', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { b2b_inbound_users_access_type: 'customMode', b2b_inbound_all_users_target: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText('Unrecognised (customMode)')).toHaveClass('text-warning')
  })

  it('shows Not reported when Cross-tenant B2B access fields are missing', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Scoped (not tenant-wide) when Cross-tenant B2B access does not target AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, b2b_inbound_users_access_type: 'blocked', b2b_inbound_all_users_target: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText('Scoped (not tenant-wide)')).toHaveClass('text-warning')
  })

  it('shows B2B direct connect blocked when targeting AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, b2b_direct_inbound_users_access_type: 'blocked', b2b_direct_inbound_all_users_target: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText('Blocked for unlisted external organisations')).not.toHaveClass('text-critical')
  })

  it('flags B2B direct connect when allowed for AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, b2b_direct_inbound_users_access_type: 'allowed', b2b_direct_inbound_all_users_target: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText('Allowed for all external organisations')).toHaveClass('text-critical')
  })

  it('shows B2B direct connect blocked under Microsoft service default', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B collaboration/ })).getByText(/Microsoft service default/)).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText(/Blocked for all external organisations \(Microsoft service default\)/)).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default outbound B2B collaboration/ })).getByText(/Microsoft service default/)).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default outbound B2B direct connect/ })).getByText(/Blocked for all external organisations \(Microsoft service default\)/)).not.toHaveClass('text-critical')
  })

  it('shows outbound B2B collaboration and direct connect blocked when targeting AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: {
        is_service_default: false,
        b2b_outbound_users_access_type: 'blocked',
        b2b_outbound_all_users_target: true,
        b2b_direct_outbound_users_access_type: 'blocked',
        b2b_direct_outbound_all_users_target: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default outbound B2B collaboration/ })).getByText('Blocked for unlisted external organisations')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default outbound B2B direct connect/ })).getByText('Blocked for unlisted external organisations')).not.toHaveClass('text-critical')
  })

  it('flags outbound B2B collaboration and direct connect when allowed for AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: {
        is_service_default: false,
        b2b_outbound_users_access_type: 'allowed',
        b2b_outbound_all_users_target: true,
        b2b_direct_outbound_users_access_type: 'allowed',
        b2b_direct_outbound_all_users_target: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default outbound B2B collaboration/ })).getByText('Allowed for all external organisations')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default outbound B2B direct connect/ })).getByText('Allowed for all external organisations')).toHaveClass('text-critical')
  })

  it('shows Scoped and Unrecognised states for outbound cross-tenant settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: {
        is_service_default: false,
        b2b_outbound_users_access_type: 'blocked',
        b2b_outbound_all_users_target: false,
        b2b_direct_outbound_users_access_type: 'customOutbound',
        b2b_direct_outbound_all_users_target: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default outbound B2B collaboration/ })).getByText('Scoped (not tenant-wide)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Default outbound B2B direct connect/ })).getByText('Unrecognised (customOutbound)')).toHaveClass('text-warning')
  })

  it('shows Scoped (not tenant-wide) when B2B direct connect does not target AllUsers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, b2b_direct_inbound_users_access_type: 'allowed', b2b_direct_inbound_all_users_target: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText('Scoped (not tenant-wide)')).toHaveClass('text-warning')
  })

  it('shows Unrecognised for unknown B2B direct connect access values', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { b2b_direct_inbound_users_access_type: 'customDirect', b2b_direct_inbound_all_users_target: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText('Unrecognised (customDirect)')).toHaveClass('text-warning')
  })

  it('shows Not reported when B2B direct connect fields are missing', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound B2B direct connect/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows inbound trust not trusted when all claims are false', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: {
        is_service_default: false,
        inbound_trust_mfa_accepted: false,
        inbound_trust_compliant_device_accepted: false,
        inbound_trust_hybrid_device_accepted: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound MFA and device trust/ })).getByText('Not trusted for unlisted external organisations')).not.toHaveClass('text-critical')
  })

  it('flags trusted external MFA and device claims in cross-tenant inbound trust', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: {
        is_service_default: false,
        inbound_trust_mfa_accepted: true,
        inbound_trust_compliant_device_accepted: true,
        inbound_trust_hybrid_device_accepted: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound MFA and device trust/ })).getByText('Trusts MFA and compliant devices')).toHaveClass('text-critical')
  })

  it('shows Microsoft service default and Not reported states for inbound trust', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound MFA and device trust/ })).getByText('Not trusted (Microsoft service default)')).not.toHaveClass('text-critical')
  })

  it('shows Not reported when inbound trust claims are omitted without service default', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_access: ok },
      cross_tenant: { is_service_default: false, inbound_trust_mfa_accepted: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Default inbound MFA and device trust/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Admin consent workflow enabled with reviewer scopes', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: ok },
      admin_consent: { is_enabled: true, reviewers_known: true, reviewer_count: 2 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Admin consent workflow/ })).getByText('Enabled (2 reviewer scopes)')).not.toHaveClass('text-critical')
  })

  it('flags Admin consent workflow when disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: ok },
      admin_consent: { is_enabled: false, reviewers_known: true, reviewer_count: 0 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Admin consent workflow/ })).getByText('Disabled')).toHaveClass('text-critical')
  })

  it('flags Admin consent workflow when enabled with no reviewers', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: ok },
      admin_consent: { is_enabled: true, reviewers_known: true, reviewer_count: 0 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Admin consent workflow/ })).getByText('Enabled (no reviewers assigned)')).toHaveClass('text-critical')
  })

  it('shows Not reported when Admin consent workflow is enabled but reviewers are unknown', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: ok },
      admin_consent: { is_enabled: true, reviewers_known: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Admin consent workflow/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Not reported when admin_consent is omitted', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Admin consent workflow/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when admin_consent_policy was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, admin_consent_policy: { status: 'no_permission', detail: 'Grant Policy.Read.All for admin consent.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for admin consent\./)).toBeInTheDocument()
  })

  it('shows App credential policy blocking new client secrets', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, restrictions_known: true, password_addition_blocked: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('New client secrets blocked')).not.toHaveClass('text-critical')
  })

  it('shows App credential policy capped within 365 days', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, restrictions_known: true, password_lifetime_capped: true, max_password_lifetime: 'P180D', max_password_lifetime_days: 180 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Client secrets limited to P180D (180 days)')).not.toHaveClass('text-critical')
  })

  it('flags App credential policy capped over 365 days', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, restrictions_known: true, password_lifetime_capped: true, max_password_lifetime: 'P730D', max_password_lifetime_days: 730 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Client secrets limited to P730D (730 days)')).toHaveClass('text-critical')
  })

  it('flags App credential policy when disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Disabled')).toHaveClass('text-critical')
  })

  it('flags App credential policy when enabled without secret restrictions', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, restrictions_known: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Enabled without secret restrictions')).toHaveClass('text-critical')
  })

  it('shows Unclear when App credential policy has unrecognised settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, restrictions_known: true, policy_unclear: true, unclear_reason: 'unrecognised maxLifetime duration' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Unclear (unrecognised maxLifetime duration)')).toHaveClass('text-warning')
  })

  it('shows Not reported when app_management is omitted', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App credential policy/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when app_management_policy was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: { status: 'no_permission', detail: 'Grant Policy.Read.All for app management.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for app management\./)).toBeInTheDocument()
  })

  it('shows App certificate policy capped within 365 days', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, key_restrictions_known: true, key_lifetime_capped: true, max_key_lifetime: 'P365D', max_key_lifetime_days: 365 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Certificates limited to P365D (365 days)')).not.toHaveClass('text-critical')
  })

  it('flags App certificate policy capped over 365 days', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, key_restrictions_known: true, key_lifetime_capped: true, max_key_lifetime: 'P730D', max_key_lifetime_days: 730 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Certificates limited to P730D (730 days)')).toHaveClass('text-critical')
  })

  it('flags App certificate policy when disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Disabled')).toHaveClass('text-critical')
  })

  it('flags App certificate policy when enabled without certificate restrictions', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, key_restrictions_known: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Enabled without certificate restrictions')).toHaveClass('text-critical')
  })

  it('shows Unclear when App certificate policy has unrecognised settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true, key_restrictions_known: true, key_policy_unclear: true, key_unclear_reason: 'unrecognised asymmetricKeyLifetime state' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Unclear (unrecognised asymmetricKeyLifetime state)')).toHaveClass('text-warning')
  })

  it('shows Not reported when app_management omits certificate restrictions', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, app_management_policy: ok },
      app_management: { is_enabled: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /App certificate policy/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Device registration MFA required and Entra LAPS enabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: ok },
      device_registration: { multi_factor_auth_configuration: 'required', local_admin_password_enabled: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA required to join or register devices/ })).getByText('Required')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Microsoft Entra ID Windows LAPS/ })).getByText('Enabled')).not.toHaveClass('text-critical')
  })

  it('flags Device registration MFA not required and Entra LAPS disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: ok },
      device_registration: { multi_factor_auth_configuration: 'notRequired', local_admin_password_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA required to join or register devices/ })).getByText('Not required')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Microsoft Entra ID Windows LAPS/ })).getByText('Disabled')).toHaveClass('text-critical')
  })

  it('shows Unrecognised and Not reported for unknown or missing device registration fields', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: ok },
      device_registration: { multi_factor_auth_configuration: 'conditional' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA required to join or register devices/ })).getByText('Unrecognised (conditional)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Microsoft Entra ID Windows LAPS/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when device_registration_policy was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: { status: 'no_permission', detail: 'Grant Policy.Read.DeviceConfiguration.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.DeviceConfiguration\./)).toBeInTheDocument()
  })

  it('shows tenant creation blocked, MSOL PowerShell blocked, and unified auth migration complete', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        allowed_to_create_tenants: false,
        block_msol_powershell: true,
        allowed_to_read_bitlocker_keys_for_owned_device: false,
        allow_email_verified_users_to_join_organization: false,
        allowed_to_sign_up_email_based_subscriptions: false,
      },
      auth_methods: { policy_migration_state: 'migrationComplete' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create Entra ID tenants/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Legacy MSOnline PowerShell/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /BitLocker recovery keys \(self-service\)/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Email-verified join and viral sign-up/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unified authentication methods policy/ })).getByText('Complete')).not.toHaveClass('text-critical')
  })

  it('flags tenant creation allowed, MSOL PowerShell allowed, and incomplete auth migration', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {
        allowed_to_create_tenants: true,
        block_msol_powershell: false,
        allowed_to_read_bitlocker_keys_for_owned_device: true,
        allow_email_verified_users_to_join_organization: true,
        allowed_to_sign_up_email_based_subscriptions: false,
      },
      auth_methods: { policy_migration_state: 'migrationInProgress' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create Entra ID tenants/ })).getByText('Allowed')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Legacy MSOnline PowerShell/ })).getByText('Allowed')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /BitLocker recovery keys \(self-service\)/ })).getByText('Allowed')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Email-verified join and viral sign-up/ })).getByText('Allowed (email-verified join)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Unified authentication methods policy/ })).getByText('Not complete (migrationInProgress)')).toHaveClass('text-critical')
  })

  it('shows Not reported and Unrecognised for missing or unknown tenant, MSOL and migration states', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok, authentication_methods: ok },
      entra_policy: {},
      auth_methods: { policy_migration_state: 'unknownFutureValue' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create Entra ID tenants/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Legacy MSOnline PowerShell/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /BitLocker recovery keys \(self-service\)/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Email-verified join and viral sign-up/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Unified authentication methods policy/ })).getByText('Unrecognised (unknownFutureValue)')).toHaveClass('text-warning')
  })

  it('shows Authenticator push context enabled and flags guest administrators', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok, privileged_roles: ok },
      auth_methods: { authenticator_state: 'enabled', authenticator_app_context: true, authenticator_location_context: true },
      privileged_identity: {
        ...snap.privileged_identity,
        assignments: [
          {
            principal_name: 'ext_partner.org#EXT#@agency.onmicrosoft.com',
            display_name: 'External Consultant',
            role_name: 'Security Administrator',
            tier: 'Tier1',
            assignment_type: 'pim_eligible',
            is_break_glass: false,
            is_guest: true,
          },
        ],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft Authenticator push context/ })).getByText('App name and location enabled')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /External Consultant/ })).getByText('(Guest account)')).toHaveClass('text-critical')
  })

  it('flags missing Authenticator push context settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: { authenticator_state: 'enabled', authenticator_app_context: true, authenticator_location_context: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft Authenticator push context/ })).getByText('Missing location context')).toHaveClass('text-critical')
  })

  it('shows Authenticator disabled, unrecognised, and not reported states cleanly', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: { authenticator_state: 'disabled' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft Authenticator push context/ })).getByText('Authenticator disabled')).not.toHaveClass('text-critical')
  })

  it('shows Unrecognised for unknown Authenticator state', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: { authenticator_state: 'futureState' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft Authenticator push context/ })).getByText('Unrecognised (futureState)')).toHaveClass('text-warning')
  })

  it('shows Not reported when Authenticator state is missing', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: {},
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft Authenticator push context/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('filters Microsoft 365 checks by area and severity', async () => {
    const snap = snapshot()
    show({
      ...snap,
      findings: [
        { check_id: 'C1', domain: 'Entra ID', severity: 'critical', title: 'Enforce MFA', status: 'fail', current_value: 'Missing.', expected: 'Required.', remediation: 'Enable MFA.', frameworks: ['CIS M365 5.2'] },
        { check_id: 'C2', domain: 'SharePoint & OneDrive', severity: 'high', title: 'Block anonymous links', status: 'fail', current_value: 'Open.', expected: 'Blocked.', remediation: 'Disable links.', frameworks: ['CIS M365 7.2'] },
        { check_id: 'C3', domain: 'SharePoint & OneDrive', severity: 'medium', title: 'Idle sign-out', status: 'pass', current_value: '1 hour.', expected: '3 hours or less.', remediation: 'None.', frameworks: ['CIS M365 7.2.10'] },
      ],
    })
    const areaSelect = await screen.findByLabelText('Area')
    const sevSelect = screen.getByLabelText('Severity')
    fireEvent.change(areaSelect, { target: { value: 'SharePoint & OneDrive' } })
    expect(screen.getByText('Showing matching checks.')).toBeVisible()
    expect(screen.getByText('Block anonymous links')).toBeVisible()
    expect(screen.queryByText('Enforce MFA')).toBeNull()

    fireEvent.change(sevSelect, { target: { value: 'medium' } })
    expect(screen.getByText('No checks need attention for the current filters.')).toBeVisible()
    expect(screen.queryAllByTestId('failed-check')).toHaveLength(0)
    expect(screen.getByText('1 check passes')).toBeVisible()
  })

  it('searches Microsoft 365 checks by keyword and framework, and resets with Clear filters', async () => {
    const snap = snapshot()
    show({
      ...snap,
      findings: [
        { check_id: 'C1', domain: 'Entra ID', severity: 'critical', title: 'Enforce MFA', status: 'fail', current_value: 'Missing.', expected: 'Required.', remediation: 'Enable MFA.', frameworks: ['CIS M365 5.2'] },
        { check_id: 'C2', domain: 'SharePoint & OneDrive', severity: 'high', title: 'Block anonymous links', status: 'fail', current_value: 'Open.', expected: 'Blocked.', remediation: 'Disable links.', frameworks: ['CIS M365 7.2'] },
      ],
    })
    const search = await screen.findByLabelText('Filter checks')
    fireEvent.change(search, { target: { value: 'CIS M365 7.2' } })
    expect(screen.getByText('Block anonymous links')).toBeVisible()
    expect(screen.queryByText('Enforce MFA')).toBeNull()

    fireEvent.change(search, { target: { value: 'no-such-check' } })
    expect(screen.getByText('No checks match the current filters.')).toBeVisible()

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(search).toHaveValue('')
    expect(screen.getByText('Enforce MFA')).toBeVisible()
    expect(screen.getByText('Block anonymous links')).toBeVisible()
  })

  it('shows Allowed when standard users can create security groups', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok },
      entra_policy: { allowed_to_create_security_groups: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create security groups/ })).getByText('Allowed')).toHaveClass('text-critical')
  })

  it('shows Blocked when standard users cannot create security groups', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok },
      entra_policy: { allowed_to_create_security_groups: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create security groups/ })).getByText('Blocked')).not.toHaveClass('text-critical')
  })

  it('shows Not reported when security group creation setting is missing', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, entra_policies: ok },
      entra_policy: {},
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users can create security groups/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Intune device health encryption and stale sync counts on Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      intune: {
        ...snap.intune,
        total_devices: 10,
        compliant_count: 6,
        non_compliant_count: 4,
        encrypted_count: 5,
        unencrypted_count: 2,
        unknown_encryption_count: 3,
        stale_devices_count: 1,
        unknown_sync_count: 2,
        jailbroken_count: 1,
        unknown_jailbreak_count: 3,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByRole('heading', { name: 'Intune device health' })).toBeVisible()
    expect(within(screen.getByRole('row', { name: /Unencrypted/ })).getByText('2')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Encryption not reported/ })).getByText('3')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Not synced in over 30 days/ })).getByText('1')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Sync time not reported/ })).getByText('2')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Jailbroken or rooted/ })).getByText('1')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Jailbreak status not reported/ })).getByText('3')).toHaveClass('text-warning')
  })

  it('shows Required when SharePoint guest invitation account match is enabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { require_accepting_user_match: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Guest invitation account match/ })).getByText('Required')).not.toHaveClass('text-critical')
  })

  it('shows Not required when SharePoint guest invitation account match is disabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { require_accepting_user_match: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Guest invitation account match/ })).getByText('Not required')).toHaveClass('text-critical')
  })

  it('shows Not reported when SharePoint guest invitation account match is missing', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: {},
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /Guest invitation account match/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows Local admin on Entra join on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: ok },
      device_registration: { multi_factor_auth_configuration: 'required', registering_users_local_admin: 'all' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Local admin on Entra join/ })).getByText('All registering users')).toHaveClass('text-critical')
  })

  it('shows Users allowed to Entra join and Device quota per user on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, device_registration_policy: ok },
      device_registration: {
        multi_factor_auth_configuration: 'required',
        allowed_to_join: 'all',
        user_device_quota: 50,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users allowed to Entra join/ })).getByText('All users')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Device quota per user/ })).getByText('50 devices (above 20)')).toHaveClass('text-critical')
  })

  it('shows External sharing domain restrictions on SharePoint tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, sharepoint_settings: ok },
      sharepoint: { sharing_domain_restriction_mode: 'allowList', sharing_allowed_domains_count: 2 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'SharePoint' }))
    expect(within(screen.getByRole('row', { name: /External sharing domain restrictions/ })).getByText('Allowlist (2 domains)')).not.toHaveClass('text-critical')
  })

  it('shows FIDO2 security keys and Email OTP states on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: { fido2_state: 'enabled', email_otp_state: 'disabled', email_otp_external_state: 'default' },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /FIDO2 security keys and passkeys/ })).getByText('Enabled')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Email one-time passcode/ })).getByText('Enabled for external ID (default)')).toHaveClass('text-critical')
  })

  it('shows healthy System-preferred MFA and Temporary Access Pass states', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: {
        system_preferred_state: 'enabled',
        system_preferred_all_users: true,
        tap_state: 'enabled',
        tap_usable_once: true,
        tap_max_lifetime_minutes: 60,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /System-preferred MFA/ })).getByText('Enabled for all users')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Temporary Access Pass/ })).getByText('One-time use (max 60 min)')).not.toHaveClass('text-critical')
  })

  it('flags unhealthy System-preferred MFA and Temporary Access Pass states', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: {
        system_preferred_state: 'enabled',
        system_preferred_all_users: false,
        system_preferred_excluded_groups: 2,
        tap_state: 'enabled',
        tap_usable_once: false,
        tap_max_lifetime_minutes: 720,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /System-preferred MFA/ })).getByText('Enabled with 2 excluded groups')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Temporary Access Pass/ })).getByText('Reusable (max 720 min)')).toHaveClass('text-critical')
  })

  it('warns on unrecognised or missing System-preferred MFA and Temporary Access Pass states', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, authentication_methods: ok },
      auth_methods: {
        system_preferred_state: 'default',
        tap_state: 'customMode',
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /System-preferred MFA/ })).getByText('Microsoft-managed default')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Temporary Access Pass/ })).getByText('Unrecognised (customMode)')).toHaveClass('text-warning')
  })

  it('shows Security Defaults enabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: ok },
      security_defaults: { is_enabled: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Security Defaults/ })).getByText('Enabled')).not.toHaveClass('text-critical')
  })

  it('shows Security Defaults disabled with active Conditional Access', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: ok, conditional_access: ok },
      security_defaults: { is_enabled: false },
      conditional_access: { ...snap.conditional_access, enabled_count: 2 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Security Defaults/ })).getByText('Disabled (Conditional Access active)')).not.toHaveClass('text-critical')
  })

  it('flags Security Defaults disabled without active Conditional Access', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: ok, conditional_access: ok },
      security_defaults: { is_enabled: false },
      conditional_access: { ...snap.conditional_access, enabled_count: 0 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Security Defaults/ })).getByText('Disabled without active Conditional Access')).toHaveClass('text-critical')
  })

  it('warns when Security Defaults is disabled and Conditional Access was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: ok, conditional_access: { status: 'no_permission', detail: 'Grant Policy.Read.All.' } },
      security_defaults: { is_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Security Defaults/ })).getByText('Disabled (Conditional Access not read)')).toHaveClass('text-warning')
  })

  it('shows Not reported when Security Defaults is_enabled is omitted', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Security Defaults/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when security_defaults was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_defaults: { status: 'no_permission', detail: 'Grant Policy.Read.All for Security Defaults.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for Security Defaults\./)).toBeInTheDocument()
  })

  it('shows hardened Global Administrator PIM policy settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, pim_role_policy: ok },
      pim_role_policy: {
        policy_found: true,
        activation_mfa_required: true,
        activation_approval_required: true,
        activation_expiration_required: true,
        activation_max_duration: 'PT8H',
        activation_max_hours: 8,
        active_admin_expiration_required: true,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA on activation/ })).getByText('Required (Azure MFA)')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Approval on activation/ })).getByText('Required')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Maximum activation duration/ })).getByText('PT8H (8 hours)')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Expiration on active assignments/ })).getByText('Required')).not.toHaveClass('text-critical')
  })

  it('shows auth context claim when PIM activation MFA uses authentication context', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, pim_role_policy: ok },
      pim_role_policy: {
        policy_found: true,
        activation_mfa_required: true,
        activation_auth_context_claim: 'c1',
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA on activation/ })).getByText('Required (auth context c1)')).not.toHaveClass('text-critical')
  })

  it('flags weak Global Administrator PIM policy settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, pim_role_policy: ok },
      pim_role_policy: {
        policy_found: true,
        activation_mfa_required: false,
        activation_approval_required: false,
        activation_expiration_required: true,
        activation_max_duration: 'PT12H',
        activation_max_hours: 12,
        active_admin_expiration_required: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA on activation/ })).getByText('Not required')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Approval on activation/ })).getByText('Not required')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Maximum activation duration/ })).getByText('PT12H (12 hours)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Expiration on active assignments/ })).getByText('Permanent allowed')).toHaveClass('text-critical')
  })

  it('shows Not reported when Global Administrator PIM policy is not found', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, pim_role_policy: ok },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /MFA on activation/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Approval on activation/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Maximum activation duration/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Expiration on active assignments/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when pim_role_policy was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, pim_role_policy: { status: 'no_permission', detail: 'Grant RoleManagementPolicy.Read.Directory.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant RoleManagementPolicy\.Read\.Directory\./)).toBeInTheDocument()
  })

  it('shows hardened Intune compliance policy settings on the Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_settings: ok },
      intune_settings: { secure_by_default: true, compliance_checkin_threshold_days: 30 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Devices without a compliance policy/ })).getByText('Marked non-compliant (secure by default)')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Compliance validity period/ })).getByText('30 days')).not.toHaveClass('text-critical')
  })

  it('flags insecure Intune compliance policy settings on the Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_settings: ok },
      intune_settings: { secure_by_default: false, compliance_checkin_threshold_days: 45 },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Devices without a compliance policy/ })).getByText('Marked compliant (bypasses Conditional Access)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Compliance validity period/ })).getByText('45 days (above 30)')).toHaveClass('text-critical')
  })

  it('shows Not reported when Intune compliance policy settings are omitted', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_settings: ok },
      intune_settings: {},
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Devices without a compliance policy/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Compliance validity period/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when intune_settings was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_settings: { status: 'no_permission', detail: 'Grant DeviceManagementServiceConfig.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByText(/Grant DeviceManagementServiceConfig\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows hardened Intune enrolment restrictions on the Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_enrollment: ok },
      intune_enrollment: {
        default_platform_policy_found: true,
        personal_allowed_platforms: [],
        unknown_personal_platforms: [],
        android_da_blocked: true,
        default_device_limit: 5,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByRole('heading', { name: 'Intune enrolment restrictions' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Personal \(BYOD\) device enrolment/ })).getByText('Blocked across Windows, macOS, iOS/iPadOS and Android Enterprise')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Legacy Android Device Administrator/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default enrolled devices per user/ })).getByText('5 devices')).toBeInTheDocument()
  })

  it('flags allowed personal enrolment and legacy Android Device Administrator on the Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_enrollment: ok },
      intune_enrollment: {
        default_platform_policy_found: true,
        personal_allowed_platforms: ['Windows', 'macOS'],
        unknown_personal_platforms: ['iOS/iPadOS'],
        android_da_blocked: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Personal \(BYOD\) device enrolment/ })).getByText('Allowed on Windows, macOS (not reported: iOS/iPadOS)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Legacy Android Device Administrator/ })).getByText('Allowed')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Default enrolled devices per user/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows warning Not reported when Intune default enrolment policy is missing or incomplete', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_enrollment: ok },
      intune_enrollment: {
        default_platform_policy_found: false,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Personal \(BYOD\) device enrolment/ })).getByText('Not reported')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Legacy Android Device Administrator/ })).getByText('Not reported')).toHaveClass('text-warning')
  })

  it('shows NotRead when intune_enrollment was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, intune_enrollment: { status: 'no_permission', detail: 'Grant DeviceManagementServiceConfig.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByText(/Grant DeviceManagementServiceConfig\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows clean Defender XDR active incidents on Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_incidents: ok },
      security_incidents: {
        active_high_count: 0,
        active_medium_count: 2,
        active_incidents: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByRole('heading', { name: 'Defender XDR active incidents' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Active High or Critical incidents/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Active Medium incidents/ })).getByText('2')).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Incidents with unknown severity or status/ })).getByText('0')).not.toHaveClass('text-warning')
  })

  it('shows active High Defender XDR incidents with titles on Devices tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_incidents: ok },
      security_incidents: {
        active_high_count: 1,
        active_medium_count: 0,
        active_incidents: [{ id: 'inc-1', display_name: 'Multi-stage credential theft', severity: 'high', status: 'active' }],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Active High or Critical incidents/ })).getByText('1')).toHaveClass('text-critical')
    expect(screen.getByText('Multi-stage credential theft')).toBeInTheDocument()
  })

  it('shows warning count for Defender XDR incidents with unknown severity or status', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_incidents: ok },
      security_incidents: {
        active_high_count: 0,
        active_medium_count: 0,
        unknown_severity_count: 1,
        unknown_status_count: 2,
        active_incidents: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(within(screen.getByRole('row', { name: /Incidents with unknown severity or status/ })).getByText('3')).toHaveClass('text-warning')
  })

  it('shows NotRead when security_incidents was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, security_incidents: { status: 'no_permission', detail: 'Grant SecurityIncident.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Devices' }))
    expect(screen.getByText(/Grant SecurityIncident\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows never expire for verified cloud-managed domains on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, domains: ok },
      domains: { managed_verified_domains: 2, expiring_domains: [], unknown_expiry_domains: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Cloud-managed password expiration/ })).getByText('Never expire (2 verified cloud-managed domains)')).not.toHaveClass('text-critical')
  })

  it('flags expiring cloud-managed domains on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, domains: ok },
      domains: { managed_verified_domains: 1, expiring_domains: ['agency.gov.au (90 days)'], unknown_expiry_domains: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Cloud-managed password expiration/ })).getByText('Passwords expire (agency.gov.au (90 days))')).toHaveClass('text-critical')
  })

  it('warns when domain password expiration is federated only or omitted', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, domains: ok },
      domains: { managed_verified_domains: 0, federated_domains: 1, expiring_domains: [], unknown_expiry_domains: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Cloud-managed password expiration/ })).getByText('Federated domains only (managed by identity provider)')).toHaveClass('text-warning')
  })

  it('warns when cloud-managed domain password expiration is not reported', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, domains: ok },
      domains: { managed_verified_domains: 1, expiring_domains: [], unknown_expiry_domains: ['agency.gov.au'] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Cloud-managed password expiration/ })).getByText('Not reported (agency.gov.au)')).toHaveClass('text-warning')
  })

  it('shows NotRead when domains was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, domains: { status: 'no_permission', detail: 'Grant Domain.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Domain\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows Microsoft Secure Score improvement actions when secure_score is covered', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, secure_score: ok },
      secure_score_actions: [
        {
          control_name: 'mdo_safelinks',
          title: 'Turn on Safe Links policies',
          category: 'Apps',
          service: 'MDO',
          score: 1,
          max_score: 9,
          score_gap: 8,
          score_pct: 11,
          implementation_cost: 'Low',
          implementation_status: 'Safe Links missing for Teams.',
          remediation: 'Enable Safe Links in Defender.',
        },
      ],
    })
    expect(await screen.findByRole('heading', { name: 'Microsoft Secure Score improvement actions' })).toBeInTheDocument()
    expect(screen.getByText('Turn on Safe Links policies')).toBeInTheDocument()
    expect(screen.getByText('1 / 9')).toBeInTheDocument()
  })

  it('hides Microsoft Secure Score improvement actions when secure_score is not covered', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, secure_score: { status: 'no_permission', detail: 'Grant SecurityEvents.Read.All.' } },
      secure_score_actions: [
        {
          control_name: 'mdo_safelinks',
          title: 'Turn on Safe Links policies',
          category: 'Apps',
          score: 0,
          score_pct: 0,
        },
      ],
    })
    await screen.findByRole('heading', { name: 'What Numbat could not read' })
    expect(screen.queryByRole('heading', { name: 'Microsoft Secure Score improvement actions' })).not.toBeInTheDocument()
  })

  it('shows tightly scoped trusted IP named locations on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, named_locations: ok },
      named_locations: { total_location_count: 2, trusted_location_count: 1, broad_trusted_ranges: [], unknown_trusted_locations: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Trusted IP named locations/ })).getByText('Tightly scoped (1 trusted IP location)')).not.toHaveClass('text-critical')
  })

  it('flags overly broad trusted IP named locations on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, named_locations: ok },
      named_locations: { total_location_count: 1, trusted_location_count: 1, broad_trusted_ranges: ['Wide (10.0.0.0/8)'], unknown_trusted_locations: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Trusted IP named locations/ })).getByText('Overly broad (Wide (10.0.0.0/8))')).toHaveClass('text-critical')
  })

  it('warns when trusted IP named location metadata is incomplete', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, named_locations: ok },
      named_locations: { total_location_count: 1, trusted_location_count: 0, broad_trusted_ranges: [], unknown_trusted_locations: ['HQ'] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Trusted IP named locations/ })).getByText('Not reported (HQ)')).toHaveClass('text-warning')
  })

  it('shows NotRead when named_locations was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, named_locations: { status: 'no_permission', detail: 'Grant Policy.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows clean message when no non-Microsoft tenant-wide OAuth grants hold high-risk scopes', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, oauth_grants: ok },
      oauth_grants: { total_all_principals_grants: 3, risky_grants: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Tenant-wide OAuth delegated grants' })).toBeInTheDocument()
    expect(screen.getByText('No non-Microsoft tenant-wide OAuth grants hold high-risk scopes.')).toBeInTheDocument()
  })

  it('shows risky tenant-wide OAuth grants with red scopes and unresolved warning', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, oauth_grants: ok },
      oauth_grants: {
        total_all_principals_grants: 4,
        risky_grants: [
          {
            client_id: 'sp-1',
            app_id: 'app-1',
            display_name: 'Vendor Sync',
            high_risk_scopes: ['Mail.ReadWrite', 'Files.ReadWrite.All'],
          },
          {
            client_id: 'sp-orphan',
            display_name: 'sp-orphan',
            high_risk_scopes: ['Directory.ReadWrite.All'],
            unknown_client: true,
          },
        ],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    const vendorRow = screen.getByRole('row', { name: /Vendor Sync/ })
    expect(within(vendorRow).getByText('Mail.ReadWrite, Files.ReadWrite.All')).toHaveClass('text-critical')
    const orphanRow = screen.getByRole('row', { name: /sp-orphan/ })
    expect(within(orphanRow).getByText('Service principal not resolved')).toBeInTheDocument()
    expect(within(orphanRow).getByText('Directory.ReadWrite.All')).toHaveClass('text-critical')
  })

  it('shows NotRead when oauth_grants was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, oauth_grants: { status: 'no_permission', detail: 'Grant Directory.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Directory\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows hardened Microsoft 365 group governance and password protection on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, group_settings: ok },
      group_settings: {
        group_unified_configured: true,
        enable_group_creation: false,
        allow_to_add_guests: false,
        password_rules_configured: true,
        enable_banned_password_check: true,
        lockout_threshold: 10,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Microsoft 365 groups and password protection' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Microsoft 365 group creation/ })).getByText('Restricted')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /External guests in Microsoft 365 groups/ })).getByText('Blocked')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Custom banned password list/ })).getByText('Enabled')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Smart Lockout threshold/ })).getByText('10 failed attempts')).not.toHaveClass('text-critical')
  })

  it('flags Microsoft defaults and permissive group governance and password settings', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, group_settings: ok },
      group_settings: {
        enable_group_creation: true,
        lockout_threshold: 15,
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft 365 group creation/ })).getByText('Allowed for all users')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /External guests in Microsoft 365 groups/ })).getByText('Allowed (Microsoft default)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Custom banned password list/ })).getByText('Disabled (Microsoft default)')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Smart Lockout threshold/ })).getByText('15 failed attempts (above 10)')).toHaveClass('text-critical')
  })

  it('warns on unrecognised group governance and password protection values', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, group_settings: ok },
      group_settings: {
        enable_group_creation_raw: 'maybe',
        allow_to_add_guests_raw: 'sometimes',
        enable_banned_password_raw: 'unknown',
        lockout_threshold_raw: 'abc',
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Microsoft 365 group creation/ })).getByText('Unrecognised (maybe)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /External guests in Microsoft 365 groups/ })).getByText('Unrecognised (sometimes)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Custom banned password list/ })).getByText('Unrecognised (unknown)')).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /Smart Lockout threshold/ })).getByText('Unrecognised (abc)')).toHaveClass('text-warning')
  })

  it('shows NotRead when group_settings was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, group_settings: { status: 'no_permission', detail: 'Grant GroupSettings.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant GroupSettings\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows clean Entra ID risky users on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_users: ok },
      risky_users: {
        confirmed_compromised_count: 0,
        high_risk_count: 0,
        medium_risk_count: 1,
        users: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Entra ID risky users' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Confirmed compromised users/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /High-risk users/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Medium-risk users/ })).getByText('1')).toBeInTheDocument()
  })

  it('shows flagged compromised and high-risk Entra ID users on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_users: ok },
      risky_users: {
        confirmed_compromised_count: 1,
        high_risk_count: 1,
        medium_risk_count: 0,
        users: [{ id: 'u-1', user_principal_name: 'alice@agency.gov.au', risk_level: 'high', risk_state: 'confirmedCompromised' }],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Confirmed compromised users/ })).getByText('1')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /High-risk users/ })).getByText('1')).toHaveClass('text-critical')
    expect(screen.getByText('alice@agency.gov.au')).toBeInTheDocument()
  })

  it('shows warning count for Entra ID risky users with unknown state or level', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_users: ok },
      risky_users: {
        confirmed_compromised_count: 0,
        high_risk_count: 0,
        medium_risk_count: 0,
        unknown_risk_count: 1,
        unknown_state_count: 2,
        users: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Users with unknown risk state or level/ })).getByText('3')).toHaveClass('text-warning')
  })

  it('shows NotRead when risky_users was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_users: { status: 'no_permission', detail: 'Grant IdentityRiskyUser.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant IdentityRiskyUser\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows clean Entra ID risky workload identities on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_workloads: ok },
      risky_workloads: {
        confirmed_compromised_count: 0,
        high_risk_count: 0,
        medium_risk_count: 2,
        workloads: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Entra ID risky workload identities' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Confirmed compromised workloads/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /High-risk workloads/ })).getByText('0')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Medium-risk workloads/ })).getByText('2')).toBeInTheDocument()
  })

  it('shows flagged compromised and high-risk Entra ID workloads on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_workloads: ok },
      risky_workloads: {
        confirmed_compromised_count: 1,
        high_risk_count: 1,
        medium_risk_count: 0,
        workloads: [{ id: 'sp-1', display_name: 'Legacy Sync App', risk_level: 'high', risk_state: 'confirmedCompromised' }],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Confirmed compromised workloads/ })).getByText('1')).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /High-risk workloads/ })).getByText('1')).toHaveClass('text-critical')
    expect(screen.getByText('Legacy Sync App')).toBeInTheDocument()
  })

  it('shows warning count for Entra ID risky workloads with unknown state or level', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_workloads: ok },
      risky_workloads: {
        confirmed_compromised_count: 0,
        high_risk_count: 0,
        medium_risk_count: 0,
        unknown_risk_count: 1,
        unknown_state_count: 2,
        workloads: [],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Workloads with unknown risk state or level/ })).getByText('3')).toHaveClass('text-warning')
  })

  it('shows NotRead when risky_workloads was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, risky_workloads: { status: 'no_permission', detail: 'Grant IdentityRiskyServicePrincipal.Read.All.' } },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant IdentityRiskyServicePrincipal\.Read\.All\./)).toBeInTheDocument()
  })

  it('shows long-lived Entra ID token lifetime policies on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, token_policies: ok, auth_flows: ok },
      token_policies: { total_policies: 1, long_lived_policies: ['Long Session (08:00:00)'], unknown_policies: [] },
      auth_flows: { self_service_sign_up_enabled: false },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Token lifetime and self-service sign-up' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Token lifetime policies/ })).getByText(/Extended past 1 hour/)).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /External self-service guest sign-up/ })).getByText('Disabled')).not.toHaveClass('text-critical')
  })

  it('shows healthy Web idle session timeout on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, idle_timeout: ok },
      idle_timeout: { total_policies: 1, default_timeout_raw: '01:00:00', default_timeout_minutes: 60, unknown_policies: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Web idle session timeout/ })).getByText('01:00:00 (60 min)')).not.toHaveClass('text-critical')
  })

  it('flags long Web idle session timeout on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, idle_timeout: ok },
      idle_timeout: { total_policies: 1, default_timeout_raw: '04:00:00', default_timeout_minutes: 240, unknown_policies: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Web idle session timeout/ })).getByText('04:00:00 (240 min)')).toHaveClass('text-critical')
  })

  it('flags missing Web idle session timeout on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, idle_timeout: ok },
      idle_timeout: { total_policies: 0, unknown_policies: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Web idle session timeout/ })).getByText('Not configured')).toHaveClass('text-critical')
  })

  it('warns for unparsed Web idle session timeout on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, idle_timeout: ok },
      idle_timeout: { total_policies: 1, unknown_policies: ['Broken Timeout'] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Web idle session timeout/ })).getByText('Unparsed (Broken Timeout)')).toHaveClass('text-warning')
  })

  it('shows warning for unparsed token lifetime policies and error when external self-service sign-up is enabled', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, token_policies: ok, auth_flows: ok },
      token_policies: { total_policies: 1, long_lived_policies: [], unknown_policies: ['Legacy Policy'] },
      auth_flows: { self_service_sign_up_enabled: true },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Token lifetime policies/ })).getByText(/Not assessed \(Legacy Policy\)/)).toHaveClass('text-warning')
    expect(within(screen.getByRole('row', { name: /External self-service guest sign-up/ })).getByText('Enabled')).toHaveClass('text-critical')
  })

  it('shows NotRead when token_policies or auth_flows was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        token_policies: { status: 'no_permission', detail: 'Grant Policy.Read.All for token policies.' },
        auth_flows: { status: 'no_permission', detail: 'Grant Policy.Read.All for auth flows.' },
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for token policies\./)).toBeInTheDocument()
    expect(screen.getByText(/Grant Policy\.Read\.All for auth flows\./)).toBeInTheDocument()
  })

  it('shows flagged cross-tenant partner trust and auto-consent overrides on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_partners: ok },
      cross_tenant_partners: {
        total_partners: 2,
        inbound_trust_partners: ['partner-a (MFA)'],
        auto_consent_partners: ['partner-b'],
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByRole('heading', { name: 'Cross-tenant partner overrides' })).toBeInTheDocument()
    expect(within(screen.getByRole('row', { name: /Partner inbound MFA and device trust/ })).getByText(/Trusted \(partner-a \(MFA\)\)/)).toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Partner automatic inbound consent/ })).getByText(/Allowed \(partner-b\)/)).toHaveClass('text-critical')
  })

  it('shows clean cross-tenant partner overrides on Identity tab', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: { ...snap.coverage, cross_tenant_partners: ok },
      cross_tenant_partners: { total_partners: 1, inbound_trust_partners: [], auto_consent_partners: [] },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(within(screen.getByRole('row', { name: /Partner inbound MFA and device trust/ })).getByText('None across 1 partner override')).not.toHaveClass('text-critical')
    expect(within(screen.getByRole('row', { name: /Partner automatic inbound consent/ })).getByText('Disabled across 1 partner override')).not.toHaveClass('text-critical')
  })

  it('shows NotRead when cross_tenant_partners was not read', async () => {
    const snap = snapshot()
    show({
      ...snap,
      coverage: {
        ...snap.coverage,
        cross_tenant_partners: { status: 'no_permission', detail: 'Grant Policy.Read.All for partner overrides.' },
      },
    })
    fireEvent.click(await screen.findByRole('tab', { name: 'Identity' }))
    expect(screen.getByText(/Grant Policy\.Read\.All for partner overrides\./)).toBeInTheDocument()
  })

  it('exports Microsoft 365 checks CSV from page actions', async () => {
    URL.createObjectURL = vi.fn(() => 'blob:m365')
    URL.revokeObjectURL = vi.fn()
    const fetchMock = show(snapshot())
    const btn = await screen.findByRole('button', { name: 'Export checks CSV' })
    fireEvent.click(btn)
    await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/v1/m365?format=checks-csv', expect.anything()))
  })
})
