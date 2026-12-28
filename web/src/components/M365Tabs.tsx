import { ChevronRight } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { api, saveFile, type HuntingQuery, type IntuneComparison } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import type { ConditionalAccessTemplate, DefenderCorrelationItem, M365Snapshot } from '../lib/types'
import { CopyButton } from './Copyable'
import { isCovered, NotRead } from './M365Coverage'
import { StatusBadge } from './ui'
import { button, inputStyle, link } from './styles'
import { scrollable } from '../lib/scrollable'


function Section({ title, about, action, children }: { title: string; about?: ReactNode; action?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-72">
          <h3 className="text-base font-semibold text-ink">{title}</h3>
          {about && <p className="mt-1 text-sm text-ink-2">{about}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
  )
}

function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div ref={scrollable('Table')} className="mt-3 panel relative overflow-x-auto">
      <table className="data-table lg:min-w-[40rem]">
        <thead>
          <tr>
            {head.map((h) => (
              <th key={h} scope="col">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody className="text-ink-2">{children}</tbody>
      </table>
    </div>
  )
}
const bad = 'font-medium text-critical'
const warn = 'font-medium text-warning'
const notReported = <span className={warn}>Not reported</span>

const GUEST_ROLE: Record<string, { label: string; restricted: boolean }> = {
  'a0b1b346-4d3e-4e8b-98f8-753987be4970': { label: 'User (same as members)', restricted: false },
  '10dae51f-b6af-4016-8d66-8c2a99b929b3': { label: 'Guest User (limited)', restricted: false },
  '2af84b1e-32c8-42b7-82bc-daa82404023b': { label: 'Restricted Guest User', restricted: true },
}

const INVITES_FROM: Record<string, { label: string; restricted: boolean }> = {
  none: { label: 'Nobody (invitations disabled)', restricted: true },
  adminsandguestinviters: { label: 'Admins and guest inviters', restricted: true },
  adminsguestinvitersandallmembers: { label: 'Admins, guest inviters and all members', restricted: false },
  everyone: { label: 'Everyone, including guests', restricted: false },
}

const LEGACY_USER_CONSENT = 'managepermissiongrantsforself.microsoft-user-default-legacy'
const LOW_USER_CONSENT = 'managepermissiongrantsforself.microsoft-user-default-low'
const RECOMMENDED_USER_CONSENT = 'managepermissiongrantsforself.microsoft-user-default-recommended'

function renderAllowedToCreateApps(allowed: boolean | undefined): ReactNode {
  if (allowed === true) return <span className={bad}>Allowed</span>
  if (allowed === false) return 'Blocked'
  return notReported
}

function renderAllowedToCreateTenants(allowed: boolean | undefined): ReactNode {
  if (allowed === true) return <span className={bad}>Allowed</span>
  if (allowed === false) return 'Blocked'
  return notReported
}

function renderAllowedToCreateSecurityGroups(allowed: boolean | undefined): ReactNode {
  if (allowed === true) return <span className={bad}>Allowed</span>
  if (allowed === false) return 'Blocked'
  return notReported
}

function renderBlockMsolPowerShell(blocked: boolean | undefined): ReactNode {
  if (blocked === true) return 'Blocked'
  if (blocked === false) return <span className={bad}>Allowed</span>
  return notReported
}

function renderBitlockerKeys(allowed: boolean | undefined): ReactNode {
  if (allowed === true) return <span className={bad}>Allowed</span>
  if (allowed === false) return 'Blocked'
  return notReported
}

function renderSelfServiceSignUp(policy: M365Snapshot['entra_policy']): ReactNode {
  const join = policy?.allow_email_verified_users_to_join_organization
  const subs = policy?.allowed_to_sign_up_email_based_subscriptions
  const allowed: string[] = []
  if (join === true) allowed.push('email-verified join')
  if (subs === true) allowed.push('viral subscriptions')
  if (allowed.length > 0) {
    return <span className={bad}>Allowed ({allowed.join(' and ')})</span>
  }
  if (join === false && subs === false) return 'Blocked'
  return notReported
}

function renderAuthMigrationState(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'migrationcomplete') return 'Complete'
  if (lower === 'premigration' || lower === 'migrationinprogress') {
    return <span className={bad}>Not complete ({trimmed})</span>
  }
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderAuthenticatorContext(am: M365Snapshot['auth_methods']): ReactNode {
  const trimmed = am?.authenticator_state?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'disabled') return 'Authenticator disabled'
  if (lower !== 'enabled') return <span className={warn}>Unrecognised ({trimmed})</span>
  const app = am?.authenticator_app_context
  const loc = am?.authenticator_location_context
  if (app === false || loc === false) {
    const missing = [!app && app === false ? 'app name' : '', !loc && loc === false ? 'location' : ''].filter(Boolean).join(' and ')
    return <span className={bad}>Missing {missing} context</span>
  }
  if (app === true && loc === true) return 'App name and location enabled'
  return notReported
}

function renderFido2State(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'enabled') return 'Enabled'
  if (lower === 'disabled') return <span className={bad}>Disabled</span>
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderSystemPreferredMFA(am: M365Snapshot['auth_methods']): ReactNode {
  const trimmed = am?.system_preferred_state?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'disabled') return <span className={bad}>Disabled</span>
  if (lower === 'default') return <span className={warn}>Microsoft-managed default</span>
  if (lower === 'enabled') {
    if (am?.system_preferred_all_users === true) return 'Enabled for all users'
    if (am?.system_preferred_all_users === false) {
      const excluded = am.system_preferred_excluded_groups ?? 0
      return (
        <span className={bad}>
          {excluded > 0 ? `Enabled with ${plural(excluded, 'excluded group')}` : 'Enabled (not all users)'}
        </span>
      )
    }
    return <span className={warn}>Enabled (incomplete targeting)</span>
  }
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderTAPPolicy(am: M365Snapshot['auth_methods']): ReactNode {
  const trimmed = am?.tap_state?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'disabled') return 'Disabled'
  if (lower === 'enabled') {
    const once = am?.tap_usable_once
    const max = am?.tap_max_lifetime_minutes
    const reusable = once === false
    const tooLong = typeof max === 'number' && (max > 480 || max <= 0)
    if (reusable && tooLong) return <span className={bad}>Reusable (max {max} min)</span>
    if (reusable) return <span className={bad}>Allows reuse</span>
    if (tooLong) return <span className={bad}>Max {max} min (over 480 min)</span>
    if (once === true && typeof max === 'number') return `One-time use (max ${max} min)`
    return <span className={warn}>Enabled (incomplete settings)</span>
  }
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderEmailOTPState(am: M365Snapshot['auth_methods']): ReactNode {
  const stRaw = am?.email_otp_state?.trim() ?? ''
  const extRaw = am?.email_otp_external_state?.trim() ?? ''
  const st = stRaw.toLowerCase()
  const ext = extRaw.toLowerCase()
  if (st === 'enabled' && (ext === 'enabled' || ext === 'default')) {
    return <span className={bad}>Enabled (internal and external)</span>
  }
  if (st === 'enabled') return <span className={bad}>Enabled</span>
  if (ext === 'enabled' || ext === 'default') return <span className={bad}>Enabled for external ID ({extRaw})</span>
  if (st === 'disabled' && ext === 'disabled') return 'Disabled'
  if (st && st !== 'disabled') return <span className={warn}>Unrecognised ({stRaw})</span>
  if (ext && ext !== 'disabled') return <span className={warn}>Unrecognised ({extRaw})</span>
  return notReported
}

function renderRiskyAppConsent(allowed: boolean | undefined): ReactNode {
  if (allowed === true) return <span className={bad}>Allowed</span>
  if (allowed === false) return 'Blocked'
  return notReported
}

function renderTokenPolicies(tp: M365Snapshot['token_policies']): ReactNode {
  const longLived = tp?.long_lived_policies ?? []
  const unknown = tp?.unknown_policies ?? []
  const total = tp?.total_policies ?? 0
  if (longLived.length > 0) {
    return (
      <span className={bad}>
        Extended past 1 hour ({longLived.join(', ')})
        {unknown.length > 0 ? `; unparsed: ${unknown.join(', ')}` : ''}
      </span>
    )
  }
  if (unknown.length > 0) {
    return <span className={warn}>Not assessed ({unknown.join(', ')})</span>
  }
  if (total === 0) return 'No custom policies (default 1 hour)'
  return `${plural(total, 'custom policy', 'custom policies')}, none extended past 1 hour`
}

function renderIdleTimeout(it: M365Snapshot['idle_timeout']): ReactNode {
  const unknown = it?.unknown_policies ?? []
  const mins = it?.default_timeout_minutes
  const raw = it?.default_timeout_raw?.trim() ?? ''
  if (typeof mins === 'number' && mins > 180) {
    return (
      <span className={bad}>
        {raw || `${mins}m`} ({mins} min)
        {unknown.length > 0 ? `; unparsed: ${unknown.join(', ')}` : ''}
      </span>
    )
  }
  if (unknown.length > 0) {
    return <span className={warn}>Unparsed ({unknown.join(', ')})</span>
  }
  if (typeof mins !== 'number') return <span className={bad}>Not configured</span>
  return `${raw || `${mins}m`} (${mins} min)`
}

function renderExternalSelfServiceSignUp(af: M365Snapshot['auth_flows']): ReactNode {
  if (af?.self_service_sign_up_enabled === true) return <span className={bad}>Enabled</span>
  if (af?.self_service_sign_up_enabled === false) return 'Disabled'
  return notReported
}

function renderCrossTenantPartnerTrust(cp: M365Snapshot['cross_tenant_partners']): ReactNode {
  const trust = cp?.inbound_trust_partners ?? []
  const total = cp?.total_partners ?? 0
  if (trust.length > 0) return <span className={bad}>Trusted ({trust.join(', ')})</span>
  if (total === 0) return 'No partner overrides configured'
  return `None across ${plural(total, 'partner override')}`
}

function renderCrossTenantPartnerAutoConsent(cp: M365Snapshot['cross_tenant_partners']): ReactNode {
  const auto = cp?.auto_consent_partners ?? []
  const total = cp?.total_partners ?? 0
  if (auto.length > 0) return <span className={bad}>Allowed ({auto.join(', ')})</span>
  if (total === 0) return 'No partner overrides configured'
  return `Disabled across ${plural(total, 'partner override')}`
}

function renderRegCampaignState(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'enabled') return 'Enabled'
  if (lower === 'disabled') return <span className={bad}>Disabled</span>
  if (lower === 'default') return <span className={warn}>Microsoft-managed default</span>
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderUserConsentPolicy(policy: M365Snapshot['entra_policy']): ReactNode {
  if (!policy?.permission_grant_policies_known || !Array.isArray(policy.permission_grant_policies_assigned)) {
    return notReported
  }
  const assigned = policy.permission_grant_policies_assigned
  if (assigned.length === 0) return 'Disabled (admin consent required)'
  const normalised = assigned.map((p) => p.trim().toLowerCase())
  if (normalised.includes(LEGACY_USER_CONSENT)) {
    return <span className={bad}>Legacy policy allows unverified apps ({assigned.join(', ')})</span>
  }
  const unknown = assigned.filter((raw) => {
    const low = raw.trim().toLowerCase()
    return low !== LOW_USER_CONSENT && low !== RECOMMENDED_USER_CONSENT
  })
  if (unknown.length > 0) {
    return <span className={warn}>Custom or unrecognised ({unknown.map((u) => u.trim() || '(blank)').join(', ')})</span>
  }
  return `Restricted to verified, low-impact permissions (${assigned.join(', ')})`
}

function renderGuestRole(roleId: string | undefined): ReactNode {
  const trimmed = roleId?.trim()
  if (!trimmed) return notReported
  const role = GUEST_ROLE[trimmed.toLowerCase()]
  if (!role) return <span className={warn}>Unrecognised ({trimmed})</span>
  return role.restricted ? role.label : <span className={bad}>{role.label}</span>
}

function renderAllowInvitesFrom(invitesFrom: string | undefined): ReactNode {
  const trimmed = invitesFrom?.trim()
  if (!trimmed) return notReported
  const policy = INVITES_FROM[trimmed.toLowerCase()]
  if (!policy) return <span className={warn}>Unrecognised ({trimmed})</span>
  return policy.restricted ? policy.label : <span className={bad}>{policy.label}</span>
}

function renderAdminConsentWorkflow(ac: M365Snapshot['admin_consent']): ReactNode {
  if (ac?.is_enabled === false) {
    return <span className={bad}>Disabled</span>
  }
  if (ac?.is_enabled === true) {
    if (!ac.reviewers_known) return notReported
    const count = ac.reviewer_count ?? 0
    if (count === 0) {
      return <span className={bad}>Enabled (no reviewers assigned)</span>
    }
    return `Enabled (${plural(count, 'reviewer scope')})`
  }
  return notReported
}

function renderAppManagementPolicy(am: M365Snapshot['app_management']): ReactNode {
  if (am?.is_enabled === false) {
    return <span className={bad}>Disabled</span>
  }
  if (am?.is_enabled !== true) {
    return notReported
  }
  if (!am.restrictions_known) {
    return notReported
  }
  if (am.password_addition_blocked) {
    return 'New client secrets blocked'
  }
  if (am.password_lifetime_capped) {
    const days = am.max_password_lifetime_days ?? 0
    const label = `Client secrets limited to ${am.max_password_lifetime || plural(days, 'day')}${am.max_password_lifetime && days > 0 ? ` (${plural(days, 'day')})` : ''}`
    return days > 365 ? <span className={bad}>{label}</span> : label
  }
  if (am.policy_unclear) {
    return <span className={warn}>Unclear ({am.unclear_reason || 'unrecognised settings'})</span>
  }
  return <span className={bad}>Enabled without secret restrictions</span>
}

function renderPIMActivationMFA(p: M365Snapshot['pim_role_policy']): ReactNode {
  if (!p?.policy_found || p.activation_mfa_required == null) return notReported
  if (p.activation_mfa_required) {
    return p.activation_auth_context_claim ? `Required (auth context ${p.activation_auth_context_claim})` : 'Required (Azure MFA)'
  }
  return <span className={bad}>Not required</span>
}

function renderPIMApproval(p: M365Snapshot['pim_role_policy']): ReactNode {
  if (!p?.policy_found || p.activation_approval_required == null) return notReported
  return p.activation_approval_required ? 'Required' : <span className={bad}>Not required</span>
}

function renderPIMDuration(p: M365Snapshot['pim_role_policy']): ReactNode {
  if (!p?.policy_found || p.activation_expiration_required == null) return notReported
  if (!p.activation_expiration_required) return <span className={bad}>No expiration required</span>
  if (p.activation_duration_unclear || !p.activation_max_hours) return <span className={warn}>Unclear</span>
  const label = `${p.activation_max_duration || plural(p.activation_max_hours, 'hour')}${p.activation_max_duration ? ` (${plural(p.activation_max_hours, 'hour')})` : ''}`
  return p.activation_max_hours > 8 ? <span className={bad}>{label}</span> : label
}

function renderPIMActiveExpiry(p: M365Snapshot['pim_role_policy']): ReactNode {
  if (!p?.policy_found || p.active_admin_expiration_required == null) return notReported
  return p.active_admin_expiration_required ? 'Required' : <span className={bad}>Permanent allowed</span>
}

function renderNamedLocations(nl: M365Snapshot['named_locations']): ReactNode {
  const broad = nl?.broad_trusted_ranges ?? []
  const unknown = nl?.unknown_trusted_locations ?? []
  const trusted = nl?.trusted_location_count ?? 0
  if (broad.length > 0) {
    return (
      <span className={bad}>
        Overly broad ({broad.join(', ')})
      </span>
    )
  }
  if (unknown.length > 0) {
    return <span className={warn}>Not reported ({unknown.join(', ')})</span>
  }
  if (trusted === 0) {
    return 'No trusted IP named locations configured'
  }
  return `Tightly scoped (${plural(trusted, 'trusted IP location')})`
}

function renderGroupCreation(gs: M365Snapshot['group_settings']): ReactNode {
  if (gs?.enable_group_creation == null && gs?.enable_group_creation_raw) {
    return <span className={warn}>Unrecognised ({gs.enable_group_creation_raw})</span>
  }
  if (gs?.enable_group_creation === false) return 'Restricted'
  if (gs?.enable_group_creation === true) return <span className={bad}>Allowed for all users</span>
  return <span className={bad}>Allowed for all users (Microsoft default)</span>
}

function renderGroupGuests(gs: M365Snapshot['group_settings']): ReactNode {
  if (gs?.allow_to_add_guests == null && gs?.allow_to_add_guests_raw) {
    return <span className={warn}>Unrecognised ({gs.allow_to_add_guests_raw})</span>
  }
  if (gs?.allow_to_add_guests === false) return 'Blocked'
  if (gs?.allow_to_add_guests === true) return <span className={bad}>Allowed</span>
  return <span className={bad}>Allowed (Microsoft default)</span>
}

function renderBannedPasswords(gs: M365Snapshot['group_settings']): ReactNode {
  if (gs?.enable_banned_password_check == null && gs?.enable_banned_password_raw) {
    return <span className={warn}>Unrecognised ({gs.enable_banned_password_raw})</span>
  }
  if (gs?.enable_banned_password_check === true) return 'Enabled'
  if (gs?.enable_banned_password_check === false) return <span className={bad}>Disabled</span>
  return <span className={bad}>Disabled (Microsoft default)</span>
}

function renderSmartLockout(gs: M365Snapshot['group_settings']): ReactNode {
  if (gs?.lockout_threshold == null && gs?.lockout_threshold_raw) {
    return <span className={warn}>Unrecognised ({gs.lockout_threshold_raw})</span>
  }
  if (gs?.lockout_threshold != null) {
    const label = plural(gs.lockout_threshold, 'failed attempt')
    return gs.lockout_threshold > 10 ? <span className={bad}>{label} (above 10)</span> : label
  }
  return 'Default (10 failed attempts)'
}

function renderDomainPasswordPolicy(d: M365Snapshot['domains']): ReactNode {
  const expiring = d?.expiring_domains ?? []
  const unknown = d?.unknown_expiry_domains ?? []
  const managed = d?.managed_verified_domains ?? 0
  const federated = d?.federated_domains ?? 0
  if (expiring.length > 0) {
    return (
      <span className={bad}>
        Passwords expire ({expiring.join(', ')})
      </span>
    )
  }
  if (managed === 0 && federated > 0) {
    return <span className={warn}>Federated domains only (managed by identity provider)</span>
  }
  if (unknown.length > 0) {
    return <span className={warn}>Not reported ({unknown.join(', ')})</span>
  }
  if (managed > 0) {
    return `Never expire (${plural(managed, 'verified cloud-managed domain')})`
  }
  return notReported
}

function renderIntuneSecureByDefault(value: boolean | undefined): ReactNode {
  if (value === true) return 'Marked non-compliant (secure by default)'
  if (value === false) return <span className={bad}>Marked compliant (bypasses Conditional Access)</span>
  return notReported
}

function renderIntuneCheckinThreshold(days: number | undefined): ReactNode {
  if (days === undefined || days <= 0) return notReported
  if (days <= 30) return plural(days, 'day')
  return <span className={bad}>{plural(days, 'day')} (above 30)</span>
}

function renderIntunePersonalEnrol(ie: M365Snapshot['intune_enrollment']): ReactNode {
  if (!ie?.default_platform_policy_found) return notReported
  const allowed = ie.personal_allowed_platforms ?? []
  const unknown = ie.unknown_personal_platforms ?? []
  if (allowed.length > 0) {
    const suffix = unknown.length > 0 ? ` (not reported: ${unknown.join(', ')})` : ''
    return <span className={bad}>Allowed on {allowed.join(', ')}{suffix}</span>
  }
  if (unknown.length > 0) {
    return <span className={warn}>Not reported ({unknown.join(', ')})</span>
  }
  return 'Blocked across Windows, macOS, iOS/iPadOS and Android Enterprise'
}

function renderIntuneAndroidDA(ie: M365Snapshot['intune_enrollment']): ReactNode {
  if (!ie?.default_platform_policy_found || ie.android_da_blocked == null) return notReported
  return ie.android_da_blocked ? 'Blocked' : <span className={bad}>Allowed</span>
}

function renderIntuneDeviceLimit(ie: M365Snapshot['intune_enrollment']): ReactNode {
  if (ie?.default_device_limit && ie.default_device_limit > 0) return plural(ie.default_device_limit, 'device')
  return notReported
}

function renderSecurityDefaults(sd: M365Snapshot['security_defaults'], caCovered: boolean, caEnabledCount: number | undefined): ReactNode {
  if (sd?.is_enabled == null) {
    return notReported
  }
  if (sd.is_enabled === true) {
    return 'Enabled'
  }
  if (!caCovered) {
    return <span className={warn}>Disabled (Conditional Access not read)</span>
  }
  if ((caEnabledCount ?? 0) > 0) {
    return 'Disabled (Conditional Access active)'
  }
  return <span className={bad}>Disabled without active Conditional Access</span>
}

function renderAppCertificatePolicy(am: M365Snapshot['app_management']): ReactNode {
  if (am?.is_enabled === false) {
    return <span className={bad}>Disabled</span>
  }
  if (am?.is_enabled !== true) {
    return notReported
  }
  if (!am.key_restrictions_known) {
    return notReported
  }
  if (am.key_lifetime_capped) {
    const days = am.max_key_lifetime_days ?? 0
    const label = `Certificates limited to ${am.max_key_lifetime || plural(days, 'day')}${am.max_key_lifetime && days > 0 ? ` (${plural(days, 'day')})` : ''}`
    return days > 365 ? <span className={bad}>{label}</span> : label
  }
  if (am.key_policy_unclear) {
    return <span className={warn}>Unclear ({am.key_unclear_reason || 'unrecognised settings'})</span>
  }
  return <span className={bad}>Enabled without certificate restrictions</span>
}

function renderDeviceJoinMFA(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  const lower = trimmed.toLowerCase()
  if (lower === 'required') return 'Required'
  if (lower === 'notrequired') return <span className={bad}>Not required</span>
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderEntraLAPS(enabled: boolean | undefined): ReactNode {
  if (enabled === true) return 'Enabled'
  if (enabled === false) return <span className={bad}>Disabled</span>
  return notReported
}

function renderJoinLocalAdmin(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  if (trimmed === 'none') return 'None'
  if (trimmed === 'selected') return 'Selected users or groups'
  if (trimmed === 'all') return <span className={bad}>All registering users</span>
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderAllowedToJoin(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  if (trimmed === 'none') return 'None'
  if (trimmed === 'selected') return 'Selected users or groups'
  if (trimmed === 'all') return <span className={bad}>All users</span>
  return <span className={warn}>Unrecognised ({trimmed})</span>
}

function renderDeviceQuota(quota: number | undefined): ReactNode {
  if (quota === undefined || quota === null || quota < 0) return notReported
  if (quota === 0) return '0 devices (blocked)'
  if (quota === 1) return '1 device'
  if (quota <= 20) return `${quota} devices`
  return <span className={bad}>{quota} devices (above 20)</span>
}

function renderCrossTenantAccess(ct: M365Snapshot['cross_tenant']): ReactNode {
  const access = ct?.b2b_inbound_users_access_type?.trim()
  const lower = access?.toLowerCase() ?? ''
  if (!lower && ct?.is_service_default === true) {
    return <span className={bad}>Allowed for all external organisations (Microsoft service default)</span>
  }
  if (lower === 'blocked' && ct?.b2b_inbound_all_users_target === true) {
    return 'Blocked for unlisted external organisations'
  }
  if (lower === 'allowed' && ct?.b2b_inbound_all_users_target === true) {
    return <span className={bad}>Allowed for all external organisations</span>
  }
  if ((lower === 'blocked' || lower === 'allowed') && ct?.b2b_inbound_all_users_target === false) {
    return <span className={warn}>Scoped (not tenant-wide)</span>
  }
  if (lower && lower !== 'blocked' && lower !== 'allowed') {
    return <span className={warn}>Unrecognised ({access})</span>
  }
  return notReported
}

function renderCrossTenantDirectConnect(ct: M365Snapshot['cross_tenant']): ReactNode {
  const access = ct?.b2b_direct_inbound_users_access_type?.trim()
  const lower = access?.toLowerCase() ?? ''
  if (!lower && ct?.is_service_default === true) {
    return 'Blocked for all external organisations (Microsoft service default)'
  }
  if (lower === 'blocked' && ct?.b2b_direct_inbound_all_users_target === true) {
    return 'Blocked for unlisted external organisations'
  }
  if (lower === 'allowed' && ct?.b2b_direct_inbound_all_users_target === true) {
    return <span className={bad}>Allowed for all external organisations</span>
  }
  if ((lower === 'blocked' || lower === 'allowed') && ct?.b2b_direct_inbound_all_users_target === false) {
    return <span className={warn}>Scoped (not tenant-wide)</span>
  }
  if (lower && lower !== 'blocked' && lower !== 'allowed') {
    return <span className={warn}>Unrecognised ({access})</span>
  }
  return notReported
}

function renderCrossTenantOutboundAccess(ct: M365Snapshot['cross_tenant']): ReactNode {
  const access = ct?.b2b_outbound_users_access_type?.trim()
  const lower = access?.toLowerCase() ?? ''
  if (!lower && ct?.is_service_default === true) {
    return <span className={bad}>Allowed for all external organisations (Microsoft service default)</span>
  }
  if (lower === 'blocked' && ct?.b2b_outbound_all_users_target === true) {
    return 'Blocked for unlisted external organisations'
  }
  if (lower === 'allowed' && ct?.b2b_outbound_all_users_target === true) {
    return <span className={bad}>Allowed for all external organisations</span>
  }
  if ((lower === 'blocked' || lower === 'allowed') && ct?.b2b_outbound_all_users_target === false) {
    return <span className={warn}>Scoped (not tenant-wide)</span>
  }
  if (lower && lower !== 'blocked' && lower !== 'allowed') {
    return <span className={warn}>Unrecognised ({access})</span>
  }
  return notReported
}

function renderCrossTenantOutboundDirectConnect(ct: M365Snapshot['cross_tenant']): ReactNode {
  const access = ct?.b2b_direct_outbound_users_access_type?.trim()
  const lower = access?.toLowerCase() ?? ''
  if (!lower && ct?.is_service_default === true) {
    return 'Blocked for all external organisations (Microsoft service default)'
  }
  if (lower === 'blocked' && ct?.b2b_direct_outbound_all_users_target === true) {
    return 'Blocked for unlisted external organisations'
  }
  if (lower === 'allowed' && ct?.b2b_direct_outbound_all_users_target === true) {
    return <span className={bad}>Allowed for all external organisations</span>
  }
  if ((lower === 'blocked' || lower === 'allowed') && ct?.b2b_direct_outbound_all_users_target === false) {
    return <span className={warn}>Scoped (not tenant-wide)</span>
  }
  if (lower && lower !== 'blocked' && lower !== 'allowed') {
    return <span className={warn}>Unrecognised ({access})</span>
  }
  return notReported
}

function renderCrossTenantInboundTrust(ct: M365Snapshot['cross_tenant']): ReactNode {
  const fields: Array<[boolean | undefined, string]> = [
    [ct?.inbound_trust_mfa_accepted, 'MFA'],
    [ct?.inbound_trust_compliant_device_accepted, 'compliant devices'],
    [ct?.inbound_trust_hybrid_device_accepted, 'hybrid Entra-joined devices'],
  ]
  const trusted = fields.filter(([v]) => v === true).map(([, label]) => label)
  const missing = fields.filter(([v]) => v === undefined).length
  if (trusted.length > 0) {
    const list = trusted.length === 1 ? trusted[0] : `${trusted.slice(0, -1).join(', ')} and ${trusted[trusted.length - 1]}`
    return <span className={bad}>Trusts {list}</span>
  }
  if (missing === 3 && ct?.is_service_default === true) {
    return 'Not trusted (Microsoft service default)'
  }
  if (missing === 0) {
    return 'Not trusted for unlisted external organisations'
  }
  return notReported
}

function renderWeakMethodState(enabled: boolean | undefined, excludedGroups: number | undefined): ReactNode {
  if (enabled === true) {
    const excluded = excludedGroups ?? 0
    return (
      <span className={bad}>
        Enabled for all users{excluded > 0 ? ` (${plural(excluded, 'group')} excluded)` : ''}
      </span>
    )
  }
  if (enabled === false) return 'Not enabled for all users'
  return notReported
}

/** What should be true of the tenant. What is not comes first, with what to do about it. */
export function Checks({ snap }: { snap: M365Snapshot }) {
  const [domain, setDomain] = useState('')
  const [severity, setSeverity] = useState<'' | 'critical' | 'high' | 'medium' | 'low'>('')
  const [query, setQuery] = useState('')
  const rank = { critical: 0, high: 1, medium: 2, low: 3 } as Record<string, number>
  const checked = snap.findings.filter((f) => f.status !== 'not_assessed')
  const failed = checked.filter((f) => f.status === 'fail').sort((a, b) => rank[a.severity] - rank[b.severity])
  const passed = checked.filter((f) => f.status === 'pass')
  const domainCounts = new Map<string, number>()
  for (const f of checked) {
    if (f.domain) domainCounts.set(f.domain, (domainCounts.get(f.domain) ?? 0) + 1)
  }
  const domains = [...domainCounts.entries()].sort(([a], [b]) => a.localeCompare(b))
  const selectedDomain = domain && domainCounts.has(domain) ? domain : ''
  const trimmedQuery = query.trim().toLowerCase()
  const matches = (f: M365Snapshot['findings'][number]) => {
    if (selectedDomain && f.domain !== selectedDomain) return false
    if (severity && f.severity !== severity) return false
    if (!trimmedQuery) return true
    const haystack = [f.check_id, f.domain, f.title, f.current_value, f.remediation, ...(f.frameworks ?? [])]
    return haystack.some((v) => v?.toLowerCase().includes(trimmedQuery))
  }
  const visibleFailed = failed.filter(matches)
  const visiblePassed = passed.filter(matches)
  const hasFilter = Boolean(selectedDomain || severity || trimmedQuery)
  const statusText =
    visibleFailed.length + visiblePassed.length === 0
      ? 'No checks match the current filters.'
      : visibleFailed.length === 0
        ? 'No checks need attention for the current filters.'
        : 'Showing matching checks.'
  return (
    <div className="space-y-8 text-sm">
      {checked.length > 1 && (
        <div className="flex flex-wrap items-center gap-3">
          {domains.length > 1 && (
            <div className="flex items-center gap-2">
              <label htmlFor="m365-domain-filter" className="text-sm font-medium text-ink-2">
                Area
              </label>
              <select
                id="m365-domain-filter"
                value={selectedDomain}
                onChange={(e) => setDomain(e.target.value)}
                className={inputStyle}
              >
                <option value="">All areas</option>
                {domains.map(([name, total]) => (
                  <option key={name} value={name}>
                    {name} ({formatNumber(total)})
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="flex items-center gap-2">
            <label htmlFor="m365-severity-filter" className="text-sm font-medium text-ink-2">
              Severity
            </label>
            <select
              id="m365-severity-filter"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as '' | 'critical' | 'high' | 'medium' | 'low')}
              className={inputStyle}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <label htmlFor="m365-search-filter" className="text-sm font-medium text-ink-2">
              Filter checks
            </label>
            <input
              id="m365-search-filter"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search checks or frameworks"
              className={inputStyle}
            />
          </div>
        </div>
      )}
      {hasFilter && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-ink-2">
          <p>{statusText}</p>
          <button
            type="button"
            onClick={() => {
              setDomain('')
              setSeverity('')
              setQuery('')
            }}
            className={link}
          >
            Clear filters
          </button>
        </div>
      )}
      {!hasFilter && failed.length === 0 ? (
        <p className="text-ink-2">Everything Numbat could check is as it should be.</p>
      ) : visibleFailed.length > 0 ? (
        <ul className="panel-list">
          {visibleFailed.map((f) => (
            <li key={f.check_id + f.title} className="grid gap-x-4 gap-y-1 py-4 sm:grid-cols-[5rem_1fr]" data-testid="failed-check">
              <div>
                <StatusBadge tone={f.severity === 'critical' ? 'red' : f.severity === 'high' ? 'amber' : 'slate'}>
                  {f.severity[0].toUpperCase() + f.severity.slice(1)}
                </StatusBadge>
              </div>
              <div>
                <p className="font-medium text-ink">{f.title}</p>
                <p className="mt-0.5 text-ink-2">{f.current_value}</p>
                <p className="mt-0.5 text-ink">{f.remediation}</p>
                {(f.frameworks ?? []).length > 0 && <p className="mt-1 text-xs text-muted">{f.frameworks?.join('. ')}</p>}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      {visiblePassed.length > 0 && (
        <details>
          <summary className="cursor-pointer font-medium text-ink">{plural(visiblePassed.length, 'check passes', 'checks pass')}</summary>
          <ul className="mt-3 panel-list">
            {visiblePassed.map((f) => (
              <li key={f.check_id + f.title} className="py-2.5">
                <p className="text-ink">{f.title}</p>
                <p className="mt-0.5 text-ink-2">{f.current_value}</p>
              </li>
            ))}
          </ul>
        </details>
      )}
      {isCovered(snap.coverage, 'secure_score') && (snap.secure_score_actions?.length ?? 0) > 0 && (
        <Section
          title="Microsoft Secure Score improvement actions"
          about="Open recommendations reported directly by Microsoft Secure Score, including Exchange Online, Defender for Office 365 and Teams."
        >
          <Table head={['Recommendation', 'Area', 'Score', 'Current state']}>
            {snap.secure_score_actions!.map((a) => (
              <tr key={a.control_name}>
                <td>
                  <span className="font-medium text-ink">{a.title}</span>
                  {a.remediation && <span className="mt-0.5 block text-xs text-ink-2">{a.remediation}</span>}
                </td>
                <td data-label="Area">
                  {[a.service, a.category].filter(Boolean).join(' / ') || 'Microsoft 365'}
                  {a.implementation_cost && <span className="block text-xs text-muted">Effort: {a.implementation_cost}</span>}
                </td>
                <td data-label="Score" className="tabular-nums">
                  {a.max_score ? `${a.score} / ${a.max_score}` : `${a.score_pct}%`}
                </td>
                <td data-label="Current state">{a.implementation_status || `${a.score_pct}% implemented`}</td>
              </tr>
            ))}
          </Table>
        </Section>
      )}
    </div>
  )
}

const HOLDS: Record<string, string> = { permanent: 'All the time', pim_eligible: 'When needed', pim_active: 'Turned on now', time_bound: 'Until a set date' }

const METHOD: Record<string, string> = {
  fido2: 'Security key or passkey',
  windowsHelloForBusiness: 'Windows Hello for Business',
  passKeyDeviceBound: 'Passkey',
  passKeyDeviceBoundAuthenticator: 'Passkey',
  macOsSecureEnclaveKey: 'Platform SSO on a Mac',
  microsoftAuthenticatorPush: 'Authenticator push',
  microsoftAuthenticatorPasswordless: 'Authenticator, without a password',
  softwareOneTimePasscode: 'Authenticator code',
  mobilePhone: 'Text message or call',
  email: 'Email',
}

const TEMPLATE_STATUS: Record<ConditionalAccessTemplate['status_in_tenant'], { label: string; tone: 'green' | 'amber' | 'slate' }> = {
  enforced: { label: 'On', tone: 'green' },
  report_only: { label: 'Only reports', tone: 'amber' },
  missing: { label: 'Missing', tone: 'amber' },
  similar: { label: 'Check yours', tone: 'slate' },
  unknown: { label: 'Not checked', tone: 'slate' },
}

/** Administrators, people with weak MFA, risky apps and Conditional Access. */
export function Identity({ snap, templates }: { snap: M365Snapshot; templates: ConditionalAccessTemplate[] }) {
  const mfa = snap.entra_mfa
  const weak = mfa.users.filter((u) => !u.is_phishing_resistant && (u.is_admin || !u.is_mfa_registered || u.methods.every((m) => ['mobilePhone', 'email'].includes(m))))
  const apps = (snap.service_principals ?? []).filter((a) => a.credential_type === 'client_secret' || a.credential_type === 'certificate')
  const entraPolicy = snap.entra_policy
  const authMethods = snap.auth_methods
  const [problem, setProblem] = useState('')
  return (
    <div className="space-y-10">
      <Section title="Administrators" about="Only two emergency accounts should hold a role all the time. Everyone else should turn it on when they need it.">
        {!isCovered(snap.coverage, 'privileged_roles') ? <NotRead coverage={snap.coverage} area="privileged_roles" /> : (
          <Table head={['Account', 'Role', 'Holds it']}>
            {snap.privileged_identity.assignments.map((a) => (
              <tr key={a.principal_name + a.role_name}>
                <td>
                  <span className="text-ink">{a.display_name}</span>
                  {a.is_guest && <span className={bad}> (Guest account)</span>}
                  <span className="block break-all text-xs text-muted">{a.principal_name}</span>
                </td>
                <td data-label="Role">{a.role_name}</td>
                <td data-label="Holds it">
                  {a.is_break_glass ? 'All the time, as an emergency account' : a.maybe_break_glass ? 'All the time. It may be for emergencies' : <span className={a.assignment_type === 'permanent' ? bad : ''}>{HOLDS[a.assignment_type] ?? a.assignment_type}</span>}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <Section
        title="People who are easy to phish"
        about={
          isCovered(snap.coverage, 'mfa_registration')
            ? `${formatNumber(mfa.phishing_resistant_count)} of ${plural(mfa.total_users, 'person', 'people')} can sign in with something a fake page cannot steal.${mfa.guests ? ` ${plural(mfa.guests, 'guest is', 'guests are')} not counted, because guests use the methods of their own organisation.` : ''} These are the ones to help first.`
            : undefined
        }
      >
        {!isCovered(snap.coverage, 'mfa_registration') ? <NotRead coverage={snap.coverage} area="mfa_registration" /> : weak.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">Nobody. Every administrator resists phishing, and everyone has MFA.</p>
        ) : (
          <Table head={['Person', 'How they sign in', 'Why it matters']}>
            {weak.map((u) => (
              <tr key={u.user_principal_name}>
                <td>
                  <span className="text-ink">{u.display_name}</span>
                  <span className="block break-all text-xs text-muted">{u.user_principal_name}</span>
                </td>
                <td data-label="Signs in with">{u.methods.length === 0 ? <span className={bad}>Password only</span> : [...new Set(u.methods.map((m) => METHOD[m] ?? m))].join(', ')}</td>
                <td data-label="Why it matters">{u.is_admin ? 'Administrator' : !u.is_mfa_registered ? 'No MFA' : 'Codes can be stolen'}</td>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <Section title="Apps with secrets or certificates" about="A client secret or certificate works for anyone who obtains it, without MFA. Use a managed identity or workload identity federation where possible.">
        {!isCovered(snap.coverage, 'app_credentials') ? <NotRead coverage={snap.coverage} area="app_credentials" /> : apps.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">No app with wide permissions uses a client secret or certificate.</p>
        ) : (
          <Table head={['App', 'Credential', 'What it can do', 'Age', 'Owner']}>
            {apps.map((a) => (
              <tr key={`${a.app_id}:${a.credential_type}`}>
                <td>
                  <span className="text-ink">{a.display_name}</span>
                  <span className="block break-all text-xs text-muted">{a.app_id}</span>
                </td>
                <td data-label="Credential">{a.credential_type === 'certificate' ? 'Certificate' : 'Client secret'}</td>
                <td data-label="Can">
                  {a.tier0_escalation && <span className={`block ${bad}`}>Can take over the tenant</span>}
                  <span className="break-words">{a.high_privilege_permissions.join(', ')}</span>
                </td>
                <td data-label="Age">
                  <span>
                    {a.secret_age_unknown ? <span className={warn}>Unknown</span> : plural(a.secret_age_days, 'day')}
                    {a.max_secret_lifetime_days != null && a.max_secret_lifetime_days > 365 && ` (lifetime ${plural(a.max_secret_lifetime_days, 'day')})`}
                  </span>
                </td>
                <td data-label="Owner" className="max-lg:break-all lg:whitespace-nowrap">{a.owner_email || 'Nobody'}</td>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <Section
        title="Tenant policies and sign-in methods"
        about="Rules that control who can register or approve apps, invite guests, and sign in with SMS or Voice."
      >
        <div className="mt-4 space-y-6">
          <div>
            <h4 className="text-sm font-semibold text-ink">Entra ID authorisation policy</h4>
            {!isCovered(snap.coverage, 'entra_policies') ? (
              <NotRead coverage={snap.coverage} area="entra_policies" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Users can register apps</td>
                  <td data-label="Current state">{renderAllowedToCreateApps(entraPolicy?.allowed_to_create_apps)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Users can create Entra ID tenants</td>
                  <td data-label="Current state">{renderAllowedToCreateTenants(entraPolicy?.allowed_to_create_tenants)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Users can create security groups</td>
                  <td data-label="Current state">{renderAllowedToCreateSecurityGroups(entraPolicy?.allowed_to_create_security_groups)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Legacy MSOnline PowerShell</td>
                  <td data-label="Current state">{renderBlockMsolPowerShell(entraPolicy?.block_msol_powershell)}</td>
                </tr>
                <tr>
                  <td className="text-ink">BitLocker recovery keys (self-service)</td>
                  <td data-label="Current state">{renderBitlockerKeys(entraPolicy?.allowed_to_read_bitlocker_keys_for_owned_device)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Email-verified join and viral sign-up</td>
                  <td data-label="Current state">{renderSelfServiceSignUp(entraPolicy)}</td>
                </tr>
                <tr>
                  <td className="text-ink">User consent policy</td>
                  <td data-label="Current state">{renderUserConsentPolicy(entraPolicy)}</td>
                </tr>
                <tr>
                  <td className="text-ink">User consent for risky apps</td>
                  <td data-label="Current state">{renderRiskyAppConsent(entraPolicy?.allow_user_consent_for_risky_apps)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Guest user role</td>
                  <td data-label="Current state">{renderGuestRole(entraPolicy?.guest_user_role_id)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Guest invitations</td>
                  <td data-label="Current state">{renderAllowInvitesFrom(entraPolicy?.allow_invites_from)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Global Administrator PIM policy</h4>
            {!isCovered(snap.coverage, 'pim_role_policy') ? (
              <NotRead coverage={snap.coverage} area="pim_role_policy" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">MFA on activation</td>
                  <td data-label="Current state">{renderPIMActivationMFA(snap.pim_role_policy)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Approval on activation</td>
                  <td data-label="Current state">{renderPIMApproval(snap.pim_role_policy)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Maximum activation duration</td>
                  <td data-label="Current state">{renderPIMDuration(snap.pim_role_policy)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Expiration on active assignments</td>
                  <td data-label="Current state">{renderPIMActiveExpiry(snap.pim_role_policy)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Security Defaults</h4>
            {!isCovered(snap.coverage, 'security_defaults') ? (
              <NotRead coverage={snap.coverage} area="security_defaults" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Security Defaults</td>
                  <td data-label="Current state">{renderSecurityDefaults(snap.security_defaults, isCovered(snap.coverage, 'conditional_access'), snap.conditional_access?.enabled_count)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Domain password expiration</h4>
            {!isCovered(snap.coverage, 'domains') ? (
              <NotRead coverage={snap.coverage} area="domains" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Cloud-managed password expiration</td>
                  <td data-label="Current state">{renderDomainPasswordPolicy(snap.domains)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Microsoft 365 groups and password protection</h4>
            {!isCovered(snap.coverage, 'group_settings') ? (
              <NotRead coverage={snap.coverage} area="group_settings" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Microsoft 365 group creation</td>
                  <td data-label="Current state">{renderGroupCreation(snap.group_settings)}</td>
                </tr>
                <tr>
                  <td className="text-ink">External guests in Microsoft 365 groups</td>
                  <td data-label="Current state">{renderGroupGuests(snap.group_settings)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Custom banned password list</td>
                  <td data-label="Current state">{renderBannedPasswords(snap.group_settings)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Smart Lockout threshold</td>
                  <td data-label="Current state">{renderSmartLockout(snap.group_settings)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Conditional Access named locations</h4>
            {!isCovered(snap.coverage, 'named_locations') ? (
              <NotRead coverage={snap.coverage} area="named_locations" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Trusted IP named locations</td>
                  <td data-label="Current state">{renderNamedLocations(snap.named_locations)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Admin consent workflow</h4>
            {!isCovered(snap.coverage, 'admin_consent_policy') ? (
              <NotRead coverage={snap.coverage} area="admin_consent_policy" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Admin consent workflow</td>
                  <td data-label="Current state">{renderAdminConsentWorkflow(snap.admin_consent)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">App credential policy</h4>
            {!isCovered(snap.coverage, 'app_management_policy') ? (
              <NotRead coverage={snap.coverage} area="app_management_policy" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">App credential policy</td>
                  <td data-label="Current state">{renderAppManagementPolicy(snap.app_management)}</td>
                </tr>
                <tr>
                  <td className="text-ink">App certificate policy</td>
                  <td data-label="Current state">{renderAppCertificatePolicy(snap.app_management)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Entra ID risky users</h4>
            {!isCovered(snap.coverage, 'risky_users') ? (
              <NotRead coverage={snap.coverage} area="risky_users" />
            ) : (
              <div className="space-y-3">
                <Table head={['Measure', 'Users']}>
                  <tr>
                    <td className="text-ink">Confirmed compromised users</td>
                    <td data-label="Users" className="tabular-nums">
                      <span className={(snap.risky_users?.confirmed_compromised_count ?? 0) > 0 ? bad : undefined}>
                        {formatNumber(snap.risky_users?.confirmed_compromised_count ?? 0)}
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">High-risk users</td>
                    <td data-label="Users" className="tabular-nums">
                      <span className={(snap.risky_users?.high_risk_count ?? 0) > 0 ? bad : undefined}>
                        {formatNumber(snap.risky_users?.high_risk_count ?? 0)}
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Medium-risk users</td>
                    <td data-label="Users" className="tabular-nums">
                      {formatNumber(snap.risky_users?.medium_risk_count ?? 0)}
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Users with unknown risk state or level</td>
                    <td data-label="Users" className="tabular-nums">
                      {(() => {
                        const unknownTotal = (snap.risky_users?.unknown_risk_count ?? 0) + (snap.risky_users?.unknown_state_count ?? 0)
                        return <span className={unknownTotal > 0 ? warn : undefined}>{formatNumber(unknownTotal)}</span>
                      })()}
                    </td>
                  </tr>
                </Table>
                {(snap.risky_users?.users?.length ?? 0) > 0 && (
                  <Table head={['User', 'Risk level', 'Risk state']}>
                    {(snap.risky_users?.users ?? []).map((u) => (
                      <tr key={u.id || u.user_principal_name}>
                        <td className="text-ink">{u.user_principal_name}</td>
                        <td data-label="Risk level">{u.risk_level}</td>
                        <td data-label="Risk state">{u.risk_state}</td>
                      </tr>
                    ))}
                  </Table>
                )}
              </div>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Token lifetime and self-service sign-up</h4>
            <Table head={['Setting', 'Current state']}>
              <tr>
                <td className="text-ink">Token lifetime policies</td>
                <td data-label="Current state">
                  {!isCovered(snap.coverage, 'token_policies') ? (
                    <NotRead coverage={snap.coverage} area="token_policies" />
                  ) : (
                    renderTokenPolicies(snap.token_policies)
                  )}
                </td>
              </tr>
              <tr>
                <td className="text-ink">Web idle session timeout</td>
                <td data-label="Current state">
                  {!isCovered(snap.coverage, 'idle_timeout') ? (
                    <NotRead coverage={snap.coverage} area="idle_timeout" />
                  ) : (
                    renderIdleTimeout(snap.idle_timeout)
                  )}
                </td>
              </tr>
              <tr>
                <td className="text-ink">External self-service guest sign-up</td>
                <td data-label="Current state">
                  {!isCovered(snap.coverage, 'auth_flows') ? (
                    <NotRead coverage={snap.coverage} area="auth_flows" />
                  ) : (
                    renderExternalSelfServiceSignUp(snap.auth_flows)
                  )}
                </td>
              </tr>
            </Table>
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Entra ID risky workload identities</h4>
            {!isCovered(snap.coverage, 'risky_workloads') ? (
              <NotRead coverage={snap.coverage} area="risky_workloads" />
            ) : (
              <div className="space-y-3">
                <Table head={['Measure', 'Workloads']}>
                  <tr>
                    <td className="text-ink">Confirmed compromised workloads</td>
                    <td data-label="Workloads" className="tabular-nums">
                      <span className={(snap.risky_workloads?.confirmed_compromised_count ?? 0) > 0 ? bad : undefined}>
                        {formatNumber(snap.risky_workloads?.confirmed_compromised_count ?? 0)}
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">High-risk workloads</td>
                    <td data-label="Workloads" className="tabular-nums">
                      <span className={(snap.risky_workloads?.high_risk_count ?? 0) > 0 ? bad : undefined}>
                        {formatNumber(snap.risky_workloads?.high_risk_count ?? 0)}
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Medium-risk workloads</td>
                    <td data-label="Workloads" className="tabular-nums">
                      {formatNumber(snap.risky_workloads?.medium_risk_count ?? 0)}
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Workloads with unknown risk state or level</td>
                    <td data-label="Workloads" className="tabular-nums">
                      {(() => {
                        const unknownTotal = (snap.risky_workloads?.unknown_risk_count ?? 0) + (snap.risky_workloads?.unknown_state_count ?? 0)
                        return <span className={unknownTotal > 0 ? warn : undefined}>{formatNumber(unknownTotal)}</span>
                      })()}
                    </td>
                  </tr>
                </Table>
                {(snap.risky_workloads?.workloads?.length ?? 0) > 0 && (
                  <Table head={['Workload', 'Risk level', 'Risk state']}>
                    {(snap.risky_workloads?.workloads ?? []).map((w) => (
                      <tr key={w.id || w.display_name}>
                        <td className="text-ink">{w.display_name}</td>
                        <td data-label="Risk level">{w.risk_level}</td>
                        <td data-label="Risk state">{w.risk_state}</td>
                      </tr>
                    ))}
                  </Table>
                )}
              </div>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Tenant-wide OAuth delegated grants</h4>
            {!isCovered(snap.coverage, 'oauth_grants') ? (
              <NotRead coverage={snap.coverage} area="oauth_grants" />
            ) : (snap.oauth_grants?.risky_grants?.length ?? 0) === 0 ? (
              <p className="mt-2 text-sm text-ink-2">No non-Microsoft tenant-wide OAuth grants hold high-risk scopes.</p>
            ) : (
              <Table head={['Application', 'High-risk scopes']}>
                {snap.oauth_grants!.risky_grants!.map((g) => (
                  <tr key={g.client_id}>
                    <td className="text-ink">
                      {g.display_name}
                      {g.unknown_client && <span className={`block text-xs ${warn}`}>Service principal not resolved</span>}
                    </td>
                    <td data-label="High-risk scopes">
                      <span className={bad}>{g.high_risk_scopes.join(', ')}</span>
                    </td>
                  </tr>
                ))}
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Device registration and LAPS</h4>
            {!isCovered(snap.coverage, 'device_registration_policy') ? (
              <NotRead coverage={snap.coverage} area="device_registration_policy" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">MFA required to join or register devices</td>
                  <td data-label="Current state">{renderDeviceJoinMFA(snap.device_registration?.multi_factor_auth_configuration)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Microsoft Entra ID Windows LAPS</td>
                  <td data-label="Current state">{renderEntraLAPS(snap.device_registration?.local_admin_password_enabled)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Local admin on Entra join</td>
                  <td data-label="Current state">{renderJoinLocalAdmin(snap.device_registration?.registering_users_local_admin)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Users allowed to Entra join</td>
                  <td data-label="Current state">{renderAllowedToJoin(snap.device_registration?.allowed_to_join)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Device quota per user</td>
                  <td data-label="Current state">{renderDeviceQuota(snap.device_registration?.user_device_quota)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Cross-tenant B2B access</h4>
            {!isCovered(snap.coverage, 'cross_tenant_access') ? (
              <NotRead coverage={snap.coverage} area="cross_tenant_access" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Default inbound B2B collaboration</td>
                  <td data-label="Current state">{renderCrossTenantAccess(snap.cross_tenant)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Default inbound B2B direct connect</td>
                  <td data-label="Current state">{renderCrossTenantDirectConnect(snap.cross_tenant)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Default outbound B2B collaboration</td>
                  <td data-label="Current state">{renderCrossTenantOutboundAccess(snap.cross_tenant)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Default outbound B2B direct connect</td>
                  <td data-label="Current state">{renderCrossTenantOutboundDirectConnect(snap.cross_tenant)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Default inbound MFA and device trust</td>
                  <td data-label="Current state">{renderCrossTenantInboundTrust(snap.cross_tenant)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Cross-tenant partner overrides</h4>
            {!isCovered(snap.coverage, 'cross_tenant_partners') ? (
              <NotRead coverage={snap.coverage} area="cross_tenant_partners" />
            ) : (
              <Table head={['Setting', 'Current state']}>
                <tr>
                  <td className="text-ink">Partner inbound MFA and device trust</td>
                  <td data-label="Current state">{renderCrossTenantPartnerTrust(snap.cross_tenant_partners)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Partner automatic inbound consent</td>
                  <td data-label="Current state">{renderCrossTenantPartnerAutoConsent(snap.cross_tenant_partners)}</td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">SMS and Voice authentication methods</h4>
            {!isCovered(snap.coverage, 'authentication_methods') ? (
              <NotRead coverage={snap.coverage} area="authentication_methods" />
            ) : (
              <Table head={['Method', 'Current state']}>
                <tr>
                  <td className="text-ink">SMS</td>
                  <td data-label="Current state">{renderWeakMethodState(authMethods?.sms_enabled_all_users, authMethods?.sms_excluded_groups)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Voice</td>
                  <td data-label="Current state">{renderWeakMethodState(authMethods?.voice_enabled_all_users, authMethods?.voice_excluded_groups)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Unified authentication methods policy</td>
                  <td data-label="Current state">{renderAuthMigrationState(authMethods?.policy_migration_state)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Microsoft Authenticator push context</td>
                  <td data-label="Current state">{renderAuthenticatorContext(authMethods)}</td>
                </tr>
                <tr>
                  <td className="text-ink">FIDO2 security keys and passkeys</td>
                  <td data-label="Current state">{renderFido2State(authMethods?.fido2_state)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Email one-time passcode</td>
                  <td data-label="Current state">{renderEmailOTPState(authMethods)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Authenticator registration campaign</td>
                  <td data-label="Current state">{renderRegCampaignState(authMethods?.registration_campaign_state)}</td>
                </tr>
                <tr>
                  <td className="text-ink">System-preferred MFA</td>
                  <td data-label="Current state">{renderSystemPreferredMFA(authMethods)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Temporary Access Pass</td>
                  <td data-label="Current state">{renderTAPPolicy(authMethods)}</td>
                </tr>
              </Table>
            )}
          </div>
        </div>
      </Section>

      <Section
        title="Conditional Access policies to have"
        about="Each one starts in report-only mode, which shows who it would block without blocking them, and leaves out your emergency accounts."
        action={
          <button type="button" onClick={() => { setProblem(''); api.policyScript().then(saveFile).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The script could not be downloaded.')) }} className={button}>
            Download a script that adds them
          </button>
        }
      >
        {problem && <p role="alert" className="mt-2 text-sm text-critical">{problem}</p>}
        <ul className="mt-3 panel-list text-sm">
          {templates.map((t) => (
            <li key={t.id} data-testid="policy">
              <details className="group">
                <summary className="own-arrow grid cursor-pointer grid-cols-[1rem_1fr] gap-x-3 gap-y-1 py-3 sm:grid-cols-[1rem_7rem_1fr]">
                  <ChevronRight aria-hidden className="mt-0.5 h-4 w-4 text-muted transition-transform group-open:rotate-90" />
                  <span><StatusBadge tone={TEMPLATE_STATUS[t.status_in_tenant].tone}>{TEMPLATE_STATUS[t.status_in_tenant].label}</StatusBadge></span>
                  <span className="col-start-2 sm:col-start-3">
                    <span className="block font-medium text-ink">{t.display_name}</span>
                    <span className="mt-0.5 block text-ink-2">
                      {t.why_it_matters}
                      {t.similar_policy && ` You have one called "${t.similar_policy}". Check that it does this.`}
                    </span>
                  </span>
                </summary>
                <div className="pb-4 pl-7 sm:pl-[9.25rem]">
                  <div className="mb-1 flex items-center justify-between gap-3 text-ink-2">
                    <p>The policy for Microsoft Graph</p>
                    <CopyButton text={JSON.stringify(t.graph_payload, null, 2)} label={`Copy the policy: ${t.display_name}`} />
                  </div>
                  <pre ref={scrollable(`The policy for Microsoft Graph: ${t.display_name}`)} className="max-h-72 overflow-auto rounded-md bg-paper-2 p-3 font-mono text-xs text-ink">{JSON.stringify(t.graph_payload, null, 2)}</pre>
                </div>
              </details>
            </li>
          ))}
        </ul>
        {isCovered(snap.coverage, 'conditional_access') && (
          <details className="mt-6 text-sm">
            <summary className="cursor-pointer font-medium text-ink">Your {plural(snap.conditional_access.policies.length, 'policy', 'policies')} now</summary>
            <Table head={['Policy', 'Applies to', 'State']}>
              {snap.conditional_access.policies.map((p) => (
                <tr key={p.id}>
                  <td className="text-ink">{p.display_name}</td>
                  <td data-label="Applies to">{p.scope_summary}</td>
                  <td data-label="State">{p.state === 'enabled' ? 'On' : p.state === 'disabled' ? 'Off' : 'Only reports'}</td>
                </tr>
              ))}
            </Table>
          </details>
        )}
      </Section>
    </div>
  )
}

const FOUND_BY: Record<DefenderCorrelationItem['correlation_status'], string> = { confirmed_both: 'Both', defender_only: 'Only Defender', numbat_only: 'Only Numbat' }

/** What Intune says about a device. Only the first kind breaks your rules. */
const INTUNE_SAYS: Record<string, string> = {
  noncompliant: 'Not compliant', conflict: 'Not compliant', error: 'Not compliant',
  compliant: 'Compliant', ingraceperiod: 'In its grace period', configmanager: 'Managed by Configuration Manager', not_in_intune: 'No',
}
const breaksRules = (d: IntuneComparison) => INTUNE_SAYS[d.intune_compliance] === 'Not compliant'

/** Servers are not usually in Intune, so that is nothing to report. */
const SERVER = /server|linux|ubuntu|debian|red hat|centos|suse/i

/** Where Intune, Defender and the agents disagree. */
export function Devices({ snap, comparison, vulnerabilities }: { snap: M365Snapshot; comparison: IntuneComparison[]; vulnerabilities: DefenderCorrelationItem[] }) {
  const [problem, setProblem] = useState('')
  const attention = comparison.filter((d) => !(d.intune_compliance === 'not_in_intune' && SERVER.test(d.os)) && (!['aligned', 'no_agent_available'].includes(d.correlation_status) || breaksRules(d)))
  const disagree = vulnerabilities.filter((v) => v.correlation_status !== 'confirmed_both')
  const defender = snap.defender
  const impaired = defender.impaired_sensors ?? 0
  const inactive = defender.inactive_sensors ?? 0
  const unknownSensors = defender.unknown_sensors ?? 0
  const unknownOnboarding = defender.unknown_onboarding_devices ?? 0
  const unknownSeverity = defender.unknown_severity_alerts ?? 0
  const unencrypted = snap.intune.unencrypted_count ?? 0
  const unknownEncryption = snap.intune.unknown_encryption_count ?? 0
  const staleDevices = snap.intune.stale_devices_count ?? 0
  const unknownSync = snap.intune.unknown_sync_count ?? 0
  const jailbroken = snap.intune.jailbroken_count ?? 0
  const unknownJailbreak = snap.intune.unknown_jailbreak_count ?? 0
  return (
    <div className="space-y-10">
      <Section
        title="Intune and the Numbat agent"
        about={isCovered(snap.coverage, 'intune') ? `${snap.intune.compliant_count} of ${plural(snap.intune.total_devices, 'managed device')} meet your Intune rules. These need a look.` : undefined}
      >
        {!isCovered(snap.coverage, 'intune') ? <NotRead coverage={snap.coverage} area="intune" /> : (
          <div className="mt-4 space-y-6">
            <div>
              <h4 className="text-sm font-semibold text-ink">Intune device health</h4>
              <Table head={['Measure', 'Devices']}>
                <tr>
                  <td className="text-ink">Managed devices</td>
                  <td data-label="Devices" className="tabular-nums">{formatNumber(snap.intune.total_devices)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Compliant</td>
                  <td data-label="Devices" className="tabular-nums">{formatNumber(snap.intune.compliant_count)}</td>
                </tr>
                <tr>
                  <td className="text-ink">Not compliant</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={snap.intune.non_compliant_count > 0 ? bad : undefined}>{formatNumber(snap.intune.non_compliant_count)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Unencrypted</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unencrypted > 0 ? bad : undefined}>{formatNumber(unencrypted)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Encryption not reported</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unknownEncryption > 0 ? warn : undefined}>{formatNumber(unknownEncryption)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Not synced in over 30 days</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={staleDevices > 0 ? bad : undefined}>{formatNumber(staleDevices)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Sync time not reported</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unknownSync > 0 ? warn : undefined}>{formatNumber(unknownSync)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Jailbroken or rooted</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={jailbroken > 0 ? bad : undefined}>{formatNumber(jailbroken)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Jailbreak status not reported</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unknownJailbreak > 0 ? warn : undefined}>{formatNumber(unknownJailbreak)}</span>
                  </td>
                </tr>
              </Table>
            </div>
            {attention.length === 0 ? (
              <p className="text-sm text-ink-2">None. Intune and the agents agree about every device.</p>
            ) : (
              <Table head={['Device', 'In Intune', 'What to do']}>
                {attention.map((d) => (
                  <tr key={d.device_name}>
                    <td>
                      <span className="text-ink">{d.device_name}</span>
                      <span className="block text-xs text-muted">{d.os}</span>
                    </td>
                    <td data-label="In Intune">
                      <span className={breaksRules(d) ? bad : undefined}>{INTUNE_SAYS[d.intune_compliance] ?? 'Not checked yet'}</span>
                    </td>
                    <td className="max-w-md">{d.recommended_action}</td>
                  </tr>
                ))}
              </Table>
            )}
          </div>
        )}
      </Section>

      <Section title="Intune compliance policy settings">
        {!isCovered(snap.coverage, 'intune_settings') ? (
          <NotRead coverage={snap.coverage} area="intune_settings" />
        ) : (
          <Table head={['Setting', 'Current state']}>
            <tr>
              <td className="text-ink">Devices without a compliance policy</td>
              <td data-label="Current state">{renderIntuneSecureByDefault(snap.intune_settings?.secure_by_default)}</td>
            </tr>
            <tr>
              <td className="text-ink">Compliance validity period</td>
              <td data-label="Current state">{renderIntuneCheckinThreshold(snap.intune_settings?.compliance_checkin_threshold_days)}</td>
            </tr>
          </Table>
        )}
      </Section>

      <Section title="Intune enrolment restrictions">
        {!isCovered(snap.coverage, 'intune_enrollment') ? (
          <NotRead coverage={snap.coverage} area="intune_enrollment" />
        ) : (
          <Table head={['Setting', 'Current state']}>
            <tr>
              <td className="text-ink">Personal (BYOD) device enrolment</td>
              <td data-label="Current state">{renderIntunePersonalEnrol(snap.intune_enrollment)}</td>
            </tr>
            <tr>
              <td className="text-ink">Legacy Android Device Administrator</td>
              <td data-label="Current state">{renderIntuneAndroidDA(snap.intune_enrollment)}</td>
            </tr>
            <tr>
              <td className="text-ink">Default enrolled devices per user</td>
              <td data-label="Current state">{renderIntuneDeviceLimit(snap.intune_enrollment)}</td>
            </tr>
          </Table>
        )}
      </Section>

      <Section
        title="Defender sensor health and alerts"
        about={
          isCovered(snap.coverage, 'defender') && defender.device_secure_score > 0
            ? `Defender Secure Score for Devices is ${formatNumber(defender.device_secure_score)}.`
            : undefined
        }
      >
        <div className="mt-4 space-y-6">
          <div>
            <h4 className="text-sm font-semibold text-ink">Sensor health</h4>
            {!isCovered(snap.coverage, 'defender_sensors') ? (
              <NotRead coverage={snap.coverage} area="defender_sensors" />
            ) : (
              <Table head={['Measure', 'Devices']}>
                <tr>
                  <td className="text-ink">Onboarded devices</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={defender.onboarded_devices === 0 && unknownOnboarding === 0 ? bad : undefined}>
                      {formatNumber(defender.onboarded_devices)}
                    </span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Impaired sensors</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={impaired > 0 ? bad : undefined}>{formatNumber(impaired)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Inactive sensors</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={inactive > 0 ? bad : undefined}>{formatNumber(inactive)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Unknown sensor health</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unknownSensors > 0 ? warn : undefined}>{formatNumber(unknownSensors)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Unknown onboarding status</td>
                  <td data-label="Devices" className="tabular-nums">
                    <span className={unknownOnboarding > 0 ? warn : undefined}>{formatNumber(unknownOnboarding)}</span>
                  </td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Active High and Critical alerts</h4>
            {!isCovered(snap.coverage, 'defender_alerts') ? (
              <NotRead coverage={snap.coverage} area="defender_alerts" />
            ) : (
              <Table head={['Measure', 'Alerts']}>
                <tr>
                  <td className="text-ink">Active High or Critical alerts</td>
                  <td data-label="Alerts" className="tabular-nums">
                    <span className={defender.active_alerts > 0 ? bad : undefined}>{formatNumber(defender.active_alerts)}</span>
                  </td>
                </tr>
                <tr>
                  <td className="text-ink">Unresolved alerts with unknown severity</td>
                  <td data-label="Alerts" className="tabular-nums">
                    <span className={unknownSeverity > 0 ? warn : undefined}>{formatNumber(unknownSeverity)}</span>
                  </td>
                </tr>
              </Table>
            )}
          </div>

          <div>
            <h4 className="text-sm font-semibold text-ink">Defender XDR active incidents</h4>
            {!isCovered(snap.coverage, 'security_incidents') ? (
              <NotRead coverage={snap.coverage} area="security_incidents" />
            ) : (
              <div className="space-y-3">
                <Table head={['Measure', 'Incidents']}>
                  <tr>
                    <td className="text-ink">Active High or Critical incidents</td>
                    <td data-label="Incidents" className="tabular-nums">
                      <span className={(snap.security_incidents?.active_high_count ?? 0) > 0 ? bad : undefined}>
                        {formatNumber(snap.security_incidents?.active_high_count ?? 0)}
                      </span>
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Active Medium incidents</td>
                    <td data-label="Incidents" className="tabular-nums">
                      {formatNumber(snap.security_incidents?.active_medium_count ?? 0)}
                    </td>
                  </tr>
                  <tr>
                    <td className="text-ink">Incidents with unknown severity or status</td>
                    <td data-label="Incidents" className="tabular-nums">
                      {(() => {
                        const unknownTotal = (snap.security_incidents?.unknown_severity_count ?? 0) + (snap.security_incidents?.unknown_status_count ?? 0)
                        return <span className={unknownTotal > 0 ? warn : undefined}>{formatNumber(unknownTotal)}</span>
                      })()}
                    </td>
                  </tr>
                </Table>
                {(snap.security_incidents?.active_incidents?.length ?? 0) > 0 && (
                  <Table head={['Incident', 'Severity', 'Status']}>
                    {(snap.security_incidents?.active_incidents ?? []).map((inc) => (
                      <tr key={inc.id || inc.display_name}>
                        <td className="text-ink">{inc.display_name}</td>
                        <td data-label="Severity">{inc.severity}</td>
                        <td data-label="Status">{inc.status}</td>
                      </tr>
                    ))}
                  </Table>
                )}
              </div>
            )}
          </div>
        </div>
      </Section>

      <Section
        title="Defender and Numbat"
        about="Both look for vulnerabilities. Where only Numbat found one, check that the endpoints are onboarded to Defender. Where only Defender did, check that they have the Numbat agent."
        action={
          vulnerabilities.length > 0 && (
            <button type="button" onClick={() => { setProblem(''); api.defenderComparison().then(saveFile).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The comparison could not be downloaded.')) }} className={button}>
              Download CSV
            </button>
          )
        }
      >
        {problem && <p role="alert" className="mt-2 text-sm text-critical">{problem}</p>}
        {!isCovered(snap.coverage, 'defender') ? <NotRead coverage={snap.coverage} area="defender" /> : disagree.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">They agree about every serious vulnerability.</p>
        ) : (
          <Table head={['Vulnerability', 'Found by', 'Endpoints']}>
            {disagree.map((v) => (
              <tr key={v.cve_id}>
                <td>
                  <span className="text-ink">{v.product}</span>
                  <span className="block text-xs text-muted">{v.cve_id}</span>
                </td>
                <td data-label="Found by">{FOUND_BY[v.correlation_status]}</td>
                <td data-label="Endpoints" className="tabular-nums">{Math.max(v.defender_machines, v.numbat_hosts_count)}</td>
              </tr>
            ))}
          </Table>
        )}
      </Section>
    </div>
  )
}

const SPF: Record<string, string> = { pass: 'Set', warn: 'Marks fakes, but lets them through', fail: 'Missing, or lets fakes through' }
const DMARC: Record<string, string> = { enforce: 'Rejects fakes', quarantine: 'Sends fakes to junk', monitor: 'Only reports', missing: 'Missing' }

/** Whether other people can send email that seems to come from the organisation. */
export function Email({ snap }: { snap: M365Snapshot }) {
  const exchange = snap.exchange_email
  return (
    <div className="space-y-10">
      <Section title="Your domains" about="All three together stop other people from sending email that seems to come from you.">
        {!isCovered(snap.coverage, 'email_authentication') ? <NotRead coverage={snap.coverage} area="email_authentication" /> : (
          <Table head={['Domain', 'SPF', 'DKIM', 'DMARC']}>
            {exchange.domains.map((d) => (
              <tr key={d.domain}>
                <td className="text-ink">{d.domain}</td>
                <td data-label="SPF"><span className={d.spf_status === 'pass' ? '' : bad}>{SPF[d.spf_status] ?? d.spf_status}</span></td>
                <td data-label="DKIM"><span className={d.dkim_status === 'pass' ? '' : bad}>{d.dkim_status === 'pass' ? 'Signing' : 'Not signing'}</span></td>
                <td data-label="DMARC">
                  <span className={d.dmarc_status === 'enforce' ? '' : bad}>{DMARC[d.dmarc_status] ?? d.dmarc_status}</span>
                  {d.dmarc_record && <code className="mt-0.5 block break-all font-mono text-xs text-muted">{d.dmarc_record}</code>}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </Section>
      <Section title="Defender for Office 365">
        {!isCovered(snap.coverage, 'exchange_protection') ? <NotRead coverage={snap.coverage} area="exchange_protection" /> : (
          <p className="mt-2 text-sm text-ink-2">
            Safe Links is <span className={exchange.safe_links_enabled ? '' : bad}>{exchange.safe_links_enabled ? 'on' : 'off'}</span>, and Safe Attachments is{' '}
            <span className={exchange.safe_attachments_enabled ? '' : bad}>{exchange.safe_attachments_enabled ? 'on' : 'off'}</span>.
          </p>
        )}
      </Section>
    </div>
  )
}

const SHARING_CAPABILITY: Record<string, { label: string; restricted: boolean }> = {
  disabled: { label: 'Disabled (no external sharing)', restricted: true },
  existingexternalusersharingonly: { label: 'Existing external users only', restricted: true },
  externalusersharingonly: { label: 'New and existing guests (no anonymous links)', restricted: true },
  externaluserandguestsharing: { label: 'Anyone links enabled (externalUserAndGuestSharing)', restricted: false },
}

function renderSharingCapability(raw: string | undefined): ReactNode {
  const trimmed = raw?.trim()
  if (!trimmed) return notReported
  const entry = SHARING_CAPABILITY[trimmed.toLowerCase()]
  if (!entry) return <span className={warn}>Unrecognised ({trimmed})</span>
  return entry.restricted ? entry.label : <span className={bad}>{entry.label}</span>
}

function renderBlockedOrAllowed(value: boolean | undefined, allowedLabel: string, blockedLabel: string): ReactNode {
  if (value === true) return <span className={bad}>{allowedLabel}</span>
  if (value === false) return blockedLabel
  return notReported
}

function formatIdleDuration(seconds: number): string {
  if (seconds % 3600 === 0) return plural(seconds / 3600, 'hour')
  if (seconds % 60 === 0) return plural(seconds / 60, 'minute')
  return plural(seconds, 'second')
}

function renderIdleSessionSignOut(spo: M365Snapshot['sharepoint']): ReactNode {
  if (spo?.idle_session_sign_out_enabled === false) {
    return <span className={bad}>Disabled</span>
  }
  if (spo?.idle_session_sign_out_enabled !== true) {
    return notReported
  }
  const seconds = spo.idle_session_sign_out_after_seconds ?? 0
  if (seconds <= 0) {
    return <span className={warn}>Enabled (timeout not reported)</span>
  }
  const label = `Enabled (${formatIdleDuration(seconds)})`
  return seconds > 10800 ? <span className={bad}>{label}</span> : label
}

function renderUnmanagedSyncApp(restricted: boolean | undefined): ReactNode {
  if (restricted === true) return 'Restricted to domain-joined devices'
  if (restricted === false) return <span className={bad}>Allowed on unmanaged devices</span>
  return notReported
}

function renderInvitedUserMatch(required: boolean | undefined): ReactNode {
  if (required === true) return 'Required'
  if (required === false) return <span className={bad}>Not required</span>
  return notReported
}

function renderSharingDomainRestriction(spo: M365Snapshot['sharepoint']): ReactNode {
  const raw = spo?.sharing_domain_restriction_mode?.trim()
  if (!raw) return notReported
  const mode = raw.toLowerCase()
  if (mode === 'allowlist') {
    const n = spo?.sharing_allowed_domains_count ?? 0
    return n > 0 ? `Allowlist (${plural(n, 'domain')})` : <span className={bad}>Allowlist (empty)</span>
  }
  if (mode === 'blocklist') {
    const n = spo?.sharing_blocked_domains_count ?? 0
    return n > 0 ? `Blocklist (${plural(n, 'domain')})` : <span className={bad}>Blocklist (empty)</span>
  }
  if (mode === 'none') return <span className={bad}>None</span>
  return <span className={warn}>Unrecognised ({raw})</span>
}

/** SharePoint and OneDrive external sharing, guest resharing, and legacy authentication controls. */
export function SharePoint({ snap }: { snap: M365Snapshot }) {
  const spo = snap.sharepoint
  return (
    <div className="space-y-10">
      <Section
        title="SharePoint and OneDrive sharing"
        about="Tenant-wide defaults controlling anonymous links, guest resharing and legacy authentication protocols."
      >
        {!isCovered(snap.coverage, 'sharepoint_settings') ? (
          <NotRead coverage={snap.coverage} area="sharepoint_settings" />
        ) : (
          <Table head={['Setting', 'Current state']}>
            <tr>
              <td className="text-ink">External sharing level</td>
              <td data-label="Current state">{renderSharingCapability(spo?.sharing_capability)}</td>
            </tr>
            <tr>
              <td className="text-ink">Guests can reshare items they do not own</td>
              <td data-label="Current state">{renderBlockedOrAllowed(spo?.resharing_by_external_users, 'Allowed', 'Blocked')}</td>
            </tr>
            <tr>
              <td className="text-ink">Guest invitation account match</td>
              <td data-label="Current state">{renderInvitedUserMatch(spo?.require_accepting_user_match)}</td>
            </tr>
            <tr>
              <td className="text-ink">External sharing domain restrictions</td>
              <td data-label="Current state">{renderSharingDomainRestriction(spo)}</td>
            </tr>
            <tr>
              <td className="text-ink">Legacy authentication protocols</td>
              <td data-label="Current state">{renderBlockedOrAllowed(spo?.legacy_auth_protocols_enabled, 'Allowed', 'Blocked')}</td>
            </tr>
            <tr>
              <td className="text-ink">Idle session sign-out</td>
              <td data-label="Current state">{renderIdleSessionSignOut(spo)}</td>
            </tr>
            <tr>
              <td className="text-ink">Unmanaged device sync</td>
              <td data-label="Current state">{renderUnmanagedSyncApp(spo?.unmanaged_sync_app_restricted)}</td>
            </tr>
          </Table>
        )}
      </Section>
    </div>
  )
}

/** Queries for people who look for attackers. They name this organisation's own endpoints and accounts. */
export function Hunting({ queries }: { queries: HuntingQuery[] }) {
  const [problem, setProblem] = useState('')
  return (
    <Section
      title="Queries for Defender and Sentinel"
      about="They look for signs that someone has used the weaknesses Numbat found. They already name your endpoints, accounts and vulnerabilities."
      action={
        <button type="button" onClick={() => { setProblem(''); api.huntingPack().then(saveFile).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The queries could not be downloaded.')) }} className={button}>
          Download all {queries.length}
        </button>
      }
    >
      {problem && <p role="alert" className="mt-2 text-sm text-critical">{problem}</p>}
      <ul className="mt-3 panel-list text-sm">
        {queries.map((q) => (
          <li key={q.id}>
            <details>
              <summary className="cursor-pointer py-3">
                <span className="font-medium text-ink">{q.title}</span>
                <span className="mt-0.5 block pl-6 text-ink-2">{q.description}</span>
              </summary>
              <div className="pb-4 pl-6">
                <div className="mb-1 flex items-center justify-between gap-3 text-ink-2">
                  <p>For {q.target}</p>
                  <CopyButton text={q.kql} label={`Copy: ${q.title}`} />
                </div>
                <pre ref={scrollable(`Hunting query: ${q.title}`)} className="max-h-72 overflow-auto rounded-md bg-paper-2 p-3 font-mono text-xs text-ink">{q.kql}</pre>
              </div>
            </details>
          </li>
        ))}
      </ul>
    </Section>
  )
}
