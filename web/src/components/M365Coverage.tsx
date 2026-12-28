import type { M365Area, M365Coverage, M365Snapshot } from '../lib/types'

const AREA_LABEL: Record<M365Area, string> = {
  secure_score: 'Microsoft Secure Score',
  intune: 'Intune devices',
  intune_settings: 'Intune compliance settings',
  intune_enrollment: 'Intune enrolment restrictions',
  conditional_access: 'Conditional Access',
  named_locations: 'Conditional Access named locations',
  security_defaults: 'Security Defaults',
  mfa_registration: 'MFA registration',
  privileged_roles: 'Administrator roles',
  pim_role_policy: 'Global Administrator PIM policy',
  entra_policies: 'Entra ID authorisation policy',
  token_policies: 'Token lifetime policies',
  idle_timeout: 'Web idle session timeout',
  auth_flows: 'External self-service guest sign-up',
  group_settings: 'Microsoft 365 groups and password protection',
  domains: 'Domain password expiration',
  admin_consent_policy: 'Admin consent workflow',
  app_management_policy: 'App credential policy',
  device_registration_policy: 'Device registration and LAPS',
  authentication_methods: 'Authentication methods',
  cross_tenant_access: 'Cross-tenant access policy',
  cross_tenant_partners: 'Cross-tenant partner overrides',
  sharepoint_settings: 'SharePoint and OneDrive sharing',
  email_authentication: 'SPF, DKIM and DMARC',
  exchange_protection: 'Safe Links and Safe Attachments',
  defender: 'Defender for Endpoint',
  defender_sensors: 'Defender sensor health',
  defender_alerts: 'Defender active alerts',
  security_incidents: 'Defender XDR incidents',
  risky_users: 'Entra ID risky users',
  risky_workloads: 'Entra ID risky workload identities',
  app_credentials: 'App secrets and permissions',
  oauth_grants: 'Tenant-wide OAuth grants',
}

/** Older snapshots have no coverage, and nothing can be claimed about them. */
export function isCovered(coverage: M365Coverage | undefined, area: M365Area): boolean {
  return coverage?.[area]?.status === 'ok'
}

/** Shown in place of a list that could not be read, so it never looks empty or clean. */
export function NotRead({ coverage, area }: { coverage?: M365Coverage; area: M365Area }) {
  return <p className="mt-2 text-sm text-warning">Numbat could not read this. {coverage?.[area]?.detail}</p>
}

/** Lists what the last sync could not read, and what would fix it. */
export function M365CoverageGaps({ coverage }: { coverage?: M365Coverage }) {
  const gaps = Object.entries(coverage ?? {}).filter(([, s]) => s.status !== 'ok') as [M365Area, NonNullable<M365Coverage[M365Area]>][]
  if (gaps.length === 0) return null
  return (
    <section className="rounded-lg border border-warning-rule bg-warning-tint px-5 py-4 text-sm text-warning">
      <h3 className="font-semibold">What Numbat could not read</h3>
      <p className="mt-1">Nothing below counts these as good.</p>
      <ul className="mt-2 list-disc space-y-1 pl-5">
        {gaps.map(([area, s]) => (
          <li key={area}>
            {AREA_LABEL[area]}. {s.detail}
          </li>
        ))}
      </ul>
    </section>
  )
}

export function M365NotConnected({ snap, action }: { snap: M365Snapshot; action?: React.ReactNode }) {
  return (
    <div className="space-y-3 text-sm text-ink-2">
      <h2 className="text-lg font-semibold text-ink">Microsoft 365 is not connected</h2>
      <p>{snap.coverage?.conditional_access?.detail}</p>
      <p>
        Register an app in Entra ID with read-only Microsoft Graph permissions, then set{' '}
        <code className="font-mono text-xs">NUMBAT_GRAPH_TENANT_ID</code>, <code className="font-mono text-xs">NUMBAT_GRAPH_CLIENT_ID</code> and{' '}
        <code className="font-mono text-xs">NUMBAT_GRAPH_CLIENT_SECRET</code> on the server. Until then, Compliance shows controls that depend on Microsoft 365 as having no evidence.
      </p>
      {action}
    </div>
  )
}
