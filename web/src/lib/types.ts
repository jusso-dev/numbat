export type Role = 'viewer' | 'auditor' | 'analyst' | 'operator' | 'approver' | 'admin'

export interface Principal {
  id: string
  email: string
  display_name: string
  role: Role
  auth_provider: string
  tenant_id?: string
  permissions: string[]
}

export interface DemoPersona {
  id: string
  email: string
  display_name: string
  role: Role
  title: string
}

export interface AuthConfig {
  local_demo_auth_enabled: boolean
  entra_oidc_enabled: boolean
  entra_tenant_id: string
  role_matrix: Record<string, string[]>
  demo_personas: DemoPersona[]
}

export interface HealthCounter {
  key: string
  label: string
  score_pct: number
  status: 'healthy' | 'warning' | 'critical' | 'unknown'
  passing: number
  total: number
  summary: string
  action_hint: string
}

export interface EstateHealth {
  overall_score_pct: number
  total_devices: number
  auto_heal_opt_in_devices: number
  open_findings: number
  extreme_findings: number
  high_findings: number
  kev_findings: number
  artex_findings: number
  overdue_48h_sla: number
  overdue_14d_sla: number
  due_soon_sla: number
  counters: HealthCounter[]
  calculated_at: string
}

export interface SoftwareItem {
  name: string
  version: string
  publisher?: string
  winget_id?: string
  install_source: string
  available_version?: string
  end_of_life?: boolean
  support_ended?: string
  replace_with?: string
}

export interface BenchmarkCheck {
  check_id: string
  title: string
  framework: string
  passed: boolean
  observed: string
  expected: string
  remediation?: string
}

export interface Device {
  id: string
  hostname: string
  fqdn: string
  os: string
  os_name: string
  os_version: string
  os_build: string
  arch: string
  ip_address: string
  internet_facing: boolean
  /** The domains of ASD Essentials that it is in, and whether somebody chose them. */
  domains?: string[]
  domains_chosen?: boolean
  criticality: string
  rollout_ring: 'canary' | 'pilot' | 'broad'
  auto_heal_opt_in: boolean
  auto_heal_permitted: boolean
  agent_version: string
  intune_device_id?: string
  entra_device_id?: string
  hardware: {
    manufacturer: string
    model: string
    serial_number: string
    cpu: string
    ram_gb: number
    disk_total_gb: number
    tpm_version: string
    secure_boot: boolean
  }
  security_posture: {
    av_product: string
    av_enabled: boolean
    av_realtime_protection: boolean
    av_signatures_up_to_date: boolean
    av_signature_version?: string
    os_patches_pending: number
    os_critical_pending: number
    os_supported: boolean
    disk_encrypted: boolean
    encryption_method: string
    firewall_enabled: boolean
    firewall_profiles_enabled: number
    asr_enabled: boolean
    asr_rules_count: number
    controlled_folder_access: boolean
    smbv1_disabled: boolean
    office_macros_restricted: boolean
    windows_laps_enabled?: boolean
    app_control?: 'enforced' | 'audit' | 'off' | ''
    failed_sections?: string[]
    winget_problem?: 'missing' | 'broken'
    listening_ports?: Array<{
      port: number
      protocol: string
      bind_address: string
      process_name?: string
      exposure: 'all_interfaces' | 'loopback'
    }>
  }
  local_admins: string[]
  benchmarks: BenchmarkCheck[]
  tags?: string[]
  software?: SoftwareItem[]
  open_vuln_count: number
  /** Why its system could not be checked for vulnerabilities. Then a count of none means nothing. */
  unchecked?: 'no_data' | 'old_data' | 'not_covered'
  critical_vuln_count: number
  last_seen_at: string
}

/** Something that should change on an endpoint. */
export interface EndpointProblem {
  id: string
  text: string
  serious: boolean
  /** The Auto-Heal setting that puts it right. */
  fix_id?: string
  /** Why Auto-Heal cannot put it right on this endpoint. */
  by_hand?: string
}
export type Endpoint = Device & { problems: EndpointProblem[] }
export interface OSSupport {
  status: 'supported' | 'ended' | 'unknown'
  ends_on?: string
  note?: string
}

export interface VulnFinding {
  id: string
  device_id: string
  hostname: string
  device_os?: string
  rollout_ring?: string
  cve_id: string
  title: string
  software_name: string
  installed_version: string
  fixed_version: string
  winget_id?: string
  cvss_score: number
  cvss_vector?: string
  epss_score: number
  in_kev: boolean
  artex_exploited: boolean
  internet_exposed: boolean
  real_risk_score: number
  risk_tier: 'extreme' | 'high' | 'medium' | 'low'
  e8_strategy: string
  sla_window_hours: number
  sla_due_at: string
  sla_status: 'overdue' | 'due_soon' | 'within_sla' | 'remediated'
  status: string
  remediation_hint: string
  /** Less urgent CVEs in the same software that the same update fixes. */
  also_fixed?: number
  /** The version that fixes every known CVE in this software. */
  update_to?: string
  /** Set instead of update_to when only the last affected version has been published. */
  newer_than?: string
  first_detected_at: string
}

export interface HealTask {
  id: string
  job_id: string
  device_id: string
  hostname: string
  ring: 'canary' | 'pilot' | 'broad'
  action_type: string
  command_preview: string
  dry_run: boolean
  status: string
  manifest_json?: string
  exit_code: number
  output?: string
  error_message?: string
  dispatched_at?: string
  completed_at?: string
  verification_status?: 'pending' | 'verified' | 'not_effective' | 'unverifiable' | ''
  verification_detail?: string
  verified_at?: string
}

export interface HealJob {
  id: string
  title: string
  action_type: 'winget_upgrade' | 'msi_install' | 'app_uninstall' | 'benchmark_fix'
  package_id?: string
  package_name?: string
  target_version?: string
  pin_version?: boolean
  download_url?: string
  expected_sha256?: string
  benchmark_fix_id?: string
  cve_id?: string
  current_ring: 'canary' | 'pilot' | 'broad'
  target_rings: string[]
  dry_run: boolean
  requires_approval: boolean
  approval_status: string
  requested_by: string
  approved_by?: string
  approval_reason?: string
  maintenance_window_id?: string
  respect_maintenance_window: boolean
  window_override?: boolean
  four_eyes_override?: boolean
  dispatch_hold?: string
  dispatch_opens_at?: string
  /** Why the next group has to wait, when the current one has not shown that the fix works. */
  promote_hold?: string
  /** Stands for everything about a request that waits for approval. */
  fingerprint?: string
  failure_threshold_pct: number
  status: string
  tasks: HealTask[]
  created_at: string
}

export interface WingetPackage {
  winget_id: string
  name: string
  publisher: string
  category: string
}

export interface BenchmarkFix {
  id: string
  title: string
  framework: string
  control_ref: string
  description: string
  command_preview: string
  risk_level: string
}

export interface MaintenanceWindow {
  id: string
  name: string
  timezone: string
  days: string[]
  start_hour: number
  end_hour: number
  enabled: boolean
  active_now?: boolean
  next_open_at?: string
  local_time_now?: string
}

export interface HealPolicy {
  id: string
  name: string
  description: string
  action_type: 'winget_upgrade' | 'msi_install' | 'app_uninstall' | 'benchmark_fix'
  package_id?: string
  package_name?: string
  target_version?: string
  /** Exactly that version, and not a newer one. */
  pin_version?: boolean
  benchmark_fix_id?: string
  target_rings: string[]
  maintenance_window_id?: string
  failure_threshold_pct: number
  e8_control?: string
  enabled: boolean
  created_by: string
}

export interface CVEAdvisory {
  cve_id: string
  title: string
  description: string
  affected_product: string
  version_lt?: string
  fixed_version: string
  cvss_score: number
  in_kev: boolean
  epss_score: number
  artex_exploited: boolean
  artex_context?: string
  source: string
  references: string[]
}

export interface UpdateEndpoint {
  device_id: string
  hostname: string
  ring: string
  installed: string
  cves: number
  exploited: number
  risk_tier: string
  internet_facing: boolean
  overdue: boolean
  in_progress: boolean
  due_at: string
}

/** One job that fixes many findings: some software, and the version that clears everything known in it. */
export interface SoftwareUpdate {
  key: string
  software: string
  installed_name: string
  kind: 'application' | 'operating_system' | 'remove' | 'no_fix' | 'restart'
  update_to?: string
  /** Set instead of update_to when only the last affected version has been published. */
  newer_than?: string
  winget_id?: string
  cves: number
  exploited: string[]
  risk_score: number
  risk_tier: 'extreme' | 'high' | 'medium' | 'low'
  overdue: number
  in_progress: number
  due_at: string
  endpoints: UpdateEndpoint[]
  worst_cve: string
  worst_cve_title: string
  /** How far an Auto-Heal fix for it has got, when there is one. */
  /** Why Auto-Heal cannot do it on the endpoint that this is about. */
  by_hand?: string
  fix_status?: string
}

export interface OpenSession {
  id: string
  email: string
  display_name: string
  role: string
  ip_address: string
  user_agent: string
  created_at: string
  last_seen_at: string
  expires_at: string
}

export interface APIToken {
  id: string
  name: string
  role: string
  created_by: string
  created_at: string
  expires_at: string
  last_used_at?: string
  revoked: boolean
}

export interface VulnFeedStatus {
  mode: string
  last_sync: string
  total: number
  known_exploited: number
  /** An omitted source does not ship with Numbat, so this server has to download it. */
  sources: { name: string; url: string; as_of?: string; missing?: string[]; omitted?: boolean }[]
  sync: { running: boolean; from_file?: boolean; checking?: boolean; step?: string; error?: string }
  advisories: CVEAdvisory[]
}

/** Where an alert or ticket is up to on its way to another system. */
export interface Delivery {
  delivery_status: 'waiting' | 'delivered' | 'failed' | 'not_sent'
  delivery_error?: string
  next_attempt_at?: string
}

export interface PSAConfig {
  id: string
  provider: string
  name: string
  /** Shortened. The full address and the credentials never leave the server. */
  endpoint: string
  project_key: string
  user?: string
  has_secret: boolean
  problem?: string
  enabled: boolean
  auto_create_on_failure: boolean
}

export interface PSATicket extends Delivery {
  id: string
  provider: string
  /** The number the ticketing system gave it, once it has one. */
  external_ref: string
  heal_job_id: string
  heal_task_id: string
  device_id: string
  title: string
  summary: string
  status: string
  created_at: string
}

export interface ScanFinding {
  id: string
  severity: string
  category: string
  title: string
  description: string
  evidence: string
  remediation: string
  host?: string
  port?: number
  protocol?: string
  /** Set when the last scan could not check this, and it is kept from an earlier one. */
  metadata?: { last_seen?: string }
}

export interface ScanRun {
  id: string
  scan_type: 'external' | 'lan' | 'owasp'
  target: string
  collector_name: string
  status: string
  started_at: string
  completed_at: string
  summary: {
    ports_open?: number[]
    ports_checked?: number
    hosts_checked?: number
    hosts_answered?: number
    /** Other names on the certificate. They are often test sites nobody meant to publish. */
    certificate_names?: string[]
    email_domain?: string
    /** Kinds of finding that could not be checked this time. */
    not_checked?: string[]
  }
  findings: ScanFinding[]
  machines?: LANMachine[]
  diff?: { new_findings: ScanFinding[]; resolved_findings: ScanFinding[]; unchanged_count: number }
  /** How many scans of this target there were before this one. */
  earlier: number
}
export interface LANMachine {
  host: string
  enrolled: boolean
  device_id?: string
  hostname?: string
}




export interface ScanSchedule {
  id: string
  name: string
  scan_type: 'external' | 'lan' | 'owasp'
  target: string
  interval_hours: number
  enabled: boolean
  last_run_at?: string
  next_run_at?: string
  /** Why the last run did not work. */
  last_error?: string
  created_by: string
}

export interface CloudResource {
  id: string
  name: string
  where: string
  note?: string
}

/** One way that a cloud service should be set up, and what Numbat found. */
export interface CloudFinding {
  id: string
  area: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  title: string
  problem: string
  why: string
  fix: string
  learn: string
  status: 'pass' | 'fail' | 'not_assessed' | 'not_applicable'
  found: string
  wrong: CloudResource[]
  wrong_total: number
  unsure: CloudResource[]
  unsure_total: number
}

export interface CloudService {
  id: string
  name: string
  connected: boolean
  /** Why the last reading failed. The snapshot is then from before that. */
  problem?: string
  snapshot: {
    synced_at: string
    scope: string[]
    findings: CloudFinding[]
    /** The parts that could not be read, and why. */
    unread?: Record<string, string>
    advice: Array<{ title: string; severity: 'high' | 'medium' | 'low'; resources: number }>
  } | null
}

export type M365Area =
  | 'secure_score'
  | 'intune'
  | 'intune_settings'
  | 'intune_enrollment'
  | 'conditional_access'
  | 'named_locations'
  | 'security_defaults'
  | 'mfa_registration'
  | 'privileged_roles'
  | 'pim_role_policy'
  | 'entra_policies'
  | 'token_policies'
  | 'idle_timeout'
  | 'auth_flows'
  | 'group_settings'
  | 'domains'
  | 'admin_consent_policy'
  | 'app_management_policy'
  | 'device_registration_policy'
  | 'authentication_methods'
  | 'cross_tenant_access'
  | 'cross_tenant_partners'
  | 'sharepoint_settings'
  | 'email_authentication'
  | 'exchange_protection'
  | 'defender'
  | 'defender_sensors'
  | 'defender_alerts'
  | 'security_incidents'
  | 'risky_users'
  | 'risky_workloads'
  | 'app_credentials'
  | 'oauth_grants'

export interface M365AreaStatus {
  status: 'ok' | 'no_permission' | 'failed' | 'not_connected' | 'not_supported'
  detail?: string
}

export type M365Coverage = Partial<Record<M365Area, M365AreaStatus>>

export interface RiskyOAuthGrant {
  client_id: string
  app_id?: string
  display_name: string
  high_risk_scopes: string[]
  unknown_client?: boolean
}

export interface SecureScoreAction {
  control_name: string
  title: string
  category: string
  service?: string
  score: number
  max_score?: number
  score_gap?: number
  score_pct: number
  implementation_cost?: string
  implementation_status?: string
  remediation?: string
}

export interface TokenPoliciesSummary {
  total_policies: number
  long_lived_policies?: string[]
  unknown_policies?: string[]
}

export interface IdleTimeoutSummary {
  total_policies: number
  default_timeout_raw?: string
  default_timeout_minutes?: number
  unknown_policies?: string[]
}

export interface AuthFlowsSummary {
  self_service_sign_up_enabled?: boolean
}

export interface CrossTenantPartnersSummary {
  total_partners: number
  inbound_trust_partners?: string[]
  auto_consent_partners?: string[]
}

export interface M365Snapshot {
  coverage?: M365Coverage
  token_policies?: TokenPoliciesSummary
  idle_timeout?: IdleTimeoutSummary
  auth_flows?: AuthFlowsSummary
  cross_tenant_partners?: CrossTenantPartnersSummary
  tenant_id: string
  tenant_name: string
  primary_domain: string
  mode: string
  synced_at: string
  secure_score_current: number
  secure_score_max: number
  secure_score_pct: number
  secure_score_actions?: SecureScoreAction[]
  intune: {
    total_devices: number
    compliant_count: number
    non_compliant_count: number
    encrypted_count: number
    unencrypted_count?: number
    unknown_encryption_count?: number
    stale_devices_count?: number
    unknown_sync_count?: number
    jailbroken_count?: number
    unknown_jailbreak_count?: number
    compliance_pct: number
    devices: Array<{
      id: string
      device_name: string
      os: string
      os_version: string
      compliance_state: string
      is_encrypted: boolean
      encryption_unknown?: boolean
      jailbroken_state?: string
      user_principal: string
      last_sync_at: string
    }>
  }
  intune_settings?: {
    secure_by_default?: boolean
    compliance_checkin_threshold_days?: number
  }
  intune_enrollment?: {
    default_platform_policy_found?: boolean
    personal_allowed_platforms?: string[]
    unknown_personal_platforms?: string[]
    android_da_blocked?: boolean
    default_device_limit?: number
  }
  defender: {
    exposure_score: number
    device_secure_score: number
    onboarded_devices: number
    impaired_sensors?: number
    inactive_sensors?: number
    unknown_sensors?: number
    unknown_onboarding_devices?: number
    active_alerts: number
    unknown_severity_alerts?: number
    vulnerabilities: Array<{
      cve_id: string
      product: string
      severity: string
      cvss: number
      exposed_machines: number
      exploit_available: boolean
      recommendation: string
    }>
  }
  security_incidents?: {
    active_high_count: number
    active_medium_count: number
    active_low_info_count?: number
    unknown_severity_count?: number
    unknown_status_count?: number
    active_incidents?: Array<{
      id: string
      display_name: string
      severity: string
      status: string
      created_date_time?: string
    }>
  }
  risky_users?: {
    confirmed_compromised_count: number
    high_risk_count: number
    medium_risk_count: number
    low_risk_count?: number
    unknown_risk_count?: number
    unknown_state_count?: number
    users?: Array<{
      id: string
      user_principal_name: string
      user_display_name?: string
      risk_level: string
      risk_state: string
      risk_detail?: string
      risk_last_updated_date_time?: string
    }>
  }
  risky_workloads?: {
    confirmed_compromised_count: number
    high_risk_count: number
    medium_risk_count: number
    low_risk_count?: number
    unknown_risk_count?: number
    unknown_state_count?: number
    workloads?: Array<{
      id: string
      app_id?: string
      display_name: string
      service_principal_type?: string
      risk_level: string
      risk_state: string
      risk_detail?: string
      risk_last_updated_date_time?: string
    }>
  }
  entra_mfa: {
    total_users: number
    /** People from outside, who are left out of the other numbers. */
    guests?: number
    mfa_registered_count: number
    phishing_resistant_count: number
    legacy_sms_voice_only_count: number
    admins_without_prmfa_count: number
    mfa_coverage_pct: number
    phishing_resistant_pct: number
    users: Array<{
      user_principal_name: string
      display_name: string
      is_admin: boolean
      is_mfa_registered: boolean
      is_phishing_resistant: boolean
      methods: string[]
    }>
  }
  conditional_access: {
    total_policies: number
    enabled_count: number
    report_only_count: number
    legacy_auth_blocked: boolean
    admin_mfa_enforced: boolean
    phishing_resistant_admins: boolean
    compliant_device_enforced: boolean
    device_code_flow_blocked?: boolean
    token_protection_enforced?: boolean
    azure_mgmt_mfa_enforced?: boolean
    admin_portals_mfa_enforced?: boolean
    policies: Array<{
      id: string
      display_name: string
      state: string
      grant_controls: string[]
      scope_summary: string
    }>
  }
  named_locations?: {
    total_location_count?: number
    trusted_location_count?: number
    broad_trusted_ranges?: string[]
    unknown_trusted_locations?: string[]
  }
  privileged_identity: {
    pim_enabled: boolean
    total_global_admins: number
    permanent_global_admins: number
    eligible_pim_assignments: number
    active_privileged_accounts: number
    assignments: Array<{
      principal_name: string
      display_name: string
      role_name: string
      tier: string
      assignment_type: string
      is_break_glass: boolean
      is_guest?: boolean
      /** Some policies leave the account out, and others do not. */
      maybe_break_glass?: boolean
    }>
  }
  entra_policy?: {
    allowed_to_create_apps?: boolean
    allowed_to_create_tenants?: boolean
    allowed_to_create_security_groups?: boolean
    block_msol_powershell?: boolean
    allowed_to_read_bitlocker_keys_for_owned_device?: boolean
    allow_email_verified_users_to_join_organization?: boolean
    allowed_to_sign_up_email_based_subscriptions?: boolean
    allow_user_consent_for_risky_apps?: boolean
    permission_grant_policies_assigned?: string[]
    permission_grant_policies_known?: boolean
    allow_invites_from?: string
    guest_user_role_id?: string
  }
  group_settings?: {
    group_unified_configured?: boolean
    enable_group_creation?: boolean
    enable_group_creation_raw?: string
    allow_to_add_guests?: boolean
    allow_to_add_guests_raw?: string
    password_rules_configured?: boolean
    enable_banned_password_check?: boolean
    enable_banned_password_raw?: string
    lockout_threshold?: number
    lockout_threshold_raw?: string
  }
  domains?: {
    managed_verified_domains?: number
    federated_domains?: number
    expiring_domains?: string[]
    unknown_expiry_domains?: string[]
  }
  pim_role_policy?: {
    policy_found?: boolean
    activation_mfa_required?: boolean
    activation_auth_context_claim?: string
    activation_approval_required?: boolean
    activation_expiration_required?: boolean
    activation_max_duration?: string
    activation_max_hours?: number
    activation_duration_unclear?: boolean
    active_admin_expiration_required?: boolean
  }
  security_defaults?: {
    is_enabled?: boolean
  }
  admin_consent?: {
    is_enabled?: boolean
    reviewers_known?: boolean
    reviewer_count?: number
    notify_reviewers?: boolean
    request_duration_in_days?: number
  }
  app_management?: {
    is_enabled?: boolean
    restrictions_known?: boolean
    password_addition_blocked?: boolean
    password_lifetime_capped?: boolean
    max_password_lifetime?: string
    max_password_lifetime_days?: number
    policy_unclear?: boolean
    unclear_reason?: string
    key_restrictions_known?: boolean
    key_lifetime_capped?: boolean
    max_key_lifetime?: string
    max_key_lifetime_days?: number
    key_policy_unclear?: boolean
    key_unclear_reason?: string
  }
  device_registration?: {
    multi_factor_auth_configuration?: string
    local_admin_password_enabled?: boolean
    registering_users_local_admin?: string
    allowed_to_join?: string
    user_device_quota?: number
  }
  auth_methods?: {
    configured_methods_found?: number
    policy_migration_state?: string
    sms_enabled_all_users?: boolean
    voice_enabled_all_users?: boolean
    sms_excluded_groups?: number
    voice_excluded_groups?: number
    weak_methods_all_users?: string[]
    authenticator_state?: string
    authenticator_app_context?: boolean
    authenticator_location_context?: boolean
    fido2_state?: string
    email_otp_state?: string
    email_otp_external_state?: string
    registration_campaign_state?: string
    system_preferred_state?: string
    system_preferred_all_users?: boolean
    system_preferred_excluded_groups?: number
    tap_state?: string
    tap_usable_once?: boolean
    tap_max_lifetime_minutes?: number
  }
  cross_tenant?: {
    is_service_default?: boolean
    b2b_inbound_users_access_type?: string
    b2b_inbound_all_users_target?: boolean
    b2b_direct_inbound_users_access_type?: string
    b2b_direct_inbound_all_users_target?: boolean
    b2b_outbound_users_access_type?: string
    b2b_outbound_all_users_target?: boolean
    b2b_direct_outbound_users_access_type?: string
    b2b_direct_outbound_all_users_target?: boolean
    inbound_trust_mfa_accepted?: boolean
    inbound_trust_compliant_device_accepted?: boolean
    inbound_trust_hybrid_device_accepted?: boolean
  }
  sharepoint?: {
    sharing_capability?: string
    resharing_by_external_users?: boolean
    require_accepting_user_match?: boolean
    legacy_auth_protocols_enabled?: boolean
    idle_session_sign_out_enabled?: boolean
    idle_session_warn_after_seconds?: number
    idle_session_sign_out_after_seconds?: number
    unmanaged_sync_app_restricted?: boolean
    sharing_domain_restriction_mode?: string
    sharing_allowed_domains_count?: number
    sharing_blocked_domains_count?: number
  }
  exchange_email: {
    safe_links_enabled: boolean
    safe_attachments_enabled: boolean
    audit_logging_enabled: boolean
    domains: Array<{
      domain: string
      spf_status: string
      spf_record: string
      dkim_status: string
      dkim_selector: string
      dmarc_status: string
      dmarc_policy: string
      dmarc_record: string
    }>
  }
  service_principals?: Array<{
    app_id: string
    display_name: string
    credential_type: string
    secret_age_days: number
    max_secret_lifetime_days?: number
    secret_age_unknown?: boolean
    high_privilege_permissions: string[]
    tier0_escalation: boolean
    owner_email: string
    risk_summary: string
  }>
  oauth_grants?: {
    total_all_principals_grants?: number
    risky_grants?: RiskyOAuthGrant[]
  }
  findings: Array<{
    check_id: string
    domain: string
    severity: string
    status: string
    title: string
    current_value: string
    expected: string
    remediation: string
    frameworks: string[]
  }>
}

export interface EssentialEightStrategyScore {
  code: string
  name: string
  achieved_ml: string
  target_ml: string
  ml1_met: boolean
  ml2_met: boolean
  ml3_met: boolean
  levels: E8Level[]
  evidence_summary: string
  next_action: string
  requirements: E8Requirement[]
}

export type E8Level = 'met' | 'gap' | 'unconfirmed'

export interface Attestation {
  id: string
  control: string
  outcome: 'met' | 'not_met' | 'not_applicable'
  statement: string
  evidence_ref?: string
  attested_by: string
  created_at: string
  expires_at: string
}

export interface E8Requirement {
  control: string
  from_level: number
  to_level: number
  statement: string
  status: ControlStatus
  evidence: string
  action?: string
  source: 'Live evidence' | 'Attestation' | 'Needs attestation'
  attestation?: Attestation
}

export type EssentialsRating = 'not_assessed' | 'not_effective' | 'partially_effective' | 'fully_effective'

export interface EssentialsStatement {
  id: string
  text: string
}

export interface EssentialsAction {
  id: string
  text: string
  domains: string[]
  techniques?: string[]
  references?: Array<{ framework: string; controls: string[] }>
  not_effective: EssentialsStatement[]
  partially_effective: EssentialsStatement[]
  fully_effective: EssentialsStatement[]
}

export interface EssentialsActionResult {
  id: string
  rating: EssentialsRating
  record?: {
    rating: EssentialsRating
    statements: string[] | null
    reason: string
    evidence_ref?: string
    assessed_by: string
    created_at: string
    expires_at: string
  }
  /** The record is past its review date, so the action counts as not assessed. */
  lapsed?: boolean
}

export interface EssentialsDomainResult {
  id: string
  name: string
  phase?: number
  fully_effective: number
  partially_effective: number
  not_effective: number
  not_assessed: number
  percent?: number
  principles: Array<{ id: string; name: string; rating: EssentialsRating; actions: EssentialsActionResult[] }>
}

export interface EssentialsView {
  framework: {
    name: string
    version: string
    source: string
    domains: Array<{ id: string; name: string; description: string }>
    principles: Array<{ id: string; name: string; function: string; text: string; actions: EssentialsAction[] }>
  }
  assessment: { domains: EssentialsDomainResult[] }
  /** The listed controls that Numbat knows something about, by control number. */
  evidence: Record<string, { statement: string; status: ControlStatus; evidence: string }>
  /** What Numbat found on the endpoints in each domain, by action. */
  domains?: Record<string, { endpoints: ScopedEndpoint[]; findings?: Record<string, Array<{ status: ControlStatus; evidence: string }>> }>
  /** Endpoints that are in no domain, because nobody has said what they are for. */
  unplaced?: ScopedEndpoint[]
}

export interface ScopedEndpoint {
  id: string
  hostname: string
  /** Somebody put it there. Numbat went by the kind of system for the others. */
  chosen?: boolean
}

export type ControlStatus = 'pass' | 'partial' | 'fail' | 'not_assessed'

export interface FrameworkScore {
  framework_id: string
  name: string
  publisher: string
  version: string
  result: string
  coverage: string
  passing: number
  partial: number
  failing: number
  not_assessed: number
  total: number
  summary: string
  controls: Array<{
    control_id: string
    strategy?: string
    title: string
    status: ControlStatus
    evidence: string
    remediation: string
    source: string
  }>
}

export interface AttackPath {
  id: string
  severity: string
  title: string
  likelihood: string
  business_risk: string
  affected_hosts: string[]
  steps: string[]
  break_the_chain: string[]
}

export interface CompliancePosture {
  /** How many there are for Auto-Heal to change. */
  windows_endpoints: number
  organisation_name: string
  generated_at: string
  essential_eight_overall_ml: string
  essential_eight_matrix: EssentialEightStrategyScore[]
  frameworks: FrameworkScore[]
  attack_paths: AttackPath[]
  attack_path_summary?: AttackPathAnalysis['summary']
  attack_path_entry_vectors?: EntryVectorSummary[]
  top_choke_points?: AttackPathChokePoint[]
  executive_narrative: string
}

export interface AuditEntry {
  seq: number
  id: string
  timestamp: string
  actor_id: string
  actor_email: string
  actor_role: string
  action: string
  resource_type: string
  resource_id: string
  outcome: string
  ip_address?: string
  details?: Record<string, unknown>
  prev_hash: string
  entry_hash: string
  /** What happened, in words. */
  said: string
  /** Who did it, which can be a person, an agent or Numbat itself. */
  by: string
  /** It was refused, or did not work. */
  problem: boolean
}

export interface AuditVerification {
  valid: boolean
  checked_entries: number
  latest_seq: number
  latest_hash: string
  first_corrupted_seq?: number
  failure_reason?: string
  verified_at: string
  /** Entries up to this one cannot be rewritten by someone who only has the database. */
  sealed_to?: number
  unchecked_seals?: number
}

export interface PostureSnapshot {
  id: string
  label: string
  recorded_at: string
  zero_trust_score_pct: number
  open_findings: number
  kev_findings: number
  overdue_48h_sla: number
  essential_eight_ml: string
}

export interface AttentionItem {
  level: 'critical' | 'warning'
  title: string
  detail: string
  action: string
  page: string
  query?: string
}

export interface OverviewUpdate {
  key: string
  software: string
  kind: SoftwareUpdate['kind']
  update_to?: string
  /** Set instead of update_to when only the last affected version has been published. */
  newer_than?: string
  risk_tier: string
  endpoints: number
  overdue: number
  exploited: number
  due_at: string
}

export interface DashboardPayload {
  organisation_name: string
  deployment_region: string
  attention: AttentionItem[]
  estate_health: EstateHealth
  endpoints_silent: number
  updates: OverviewUpdate[]
  updates_total: number
  updates_overdue: number
  essential_eight_overall_ml: string
  essential_eight_result: string
  attack_path_summary?: AttackPathAnalysis['summary']
  top_choke_points?: AttackPathChokePoint[]
  posture_trends?: PostureSnapshot[]
  /** What the few best fixes would achieve together. */
  best_fixes?: { fixes: number; critical_before: number; critical_after: number }
}

export interface IntuneProactiveRemediation {
  id: string
  name: string
  control_id: string
  choke_point_id: string
  run_as_account: string
  summary: string
  detect_filename: string
  detect_script: string
  remediate_filename: string
  remediate_script: string
}

export interface EnrolmentToken {
  id: string
  name: string
  token_prefix: string
  default_ring: string
  allow_auto_heal: boolean
  expires_at: string
  created_by: string
  created_at: string
  uses_count: number
  /** How many endpoints it lets in, or 0 for no limit. */
  max_uses: number
  revoked: boolean
}

export interface AlertChannel {
  id: string
  provider: 'teams' | 'webhook'
  name: string
  /** Shortened, because the full address usually contains a secret. */
  endpoint: string
  problem?: string
  event_types: string[]
  enabled: boolean
  updated_at?: string
}

export interface AlertEvent extends Delivery {
  id: string
  channel_id: string
  channel_name: string
  provider: string
  event_type: string
  severity: string
  title: string
  summary: string
  created_at: string
}

export interface FleetSoftwareEntry {
  name: string
  publisher: string
  winget_id?: string
  versions: string[]
  device_count: number
  hostnames: string[]
  device_ids: string[]
  install_sources: string[]
  end_of_life: boolean
  /** The installed versions that the vendor no longer fixes, the last day it did, and what to move to. */
  unsupported_versions?: string[]
  support_ended?: string
  replace_with?: string
  open_vuln_count: number
  /** It came with a system that could not be checked for vulnerabilities. */
  unchecked?: boolean
  highest_risk_tier: string
  fixed_version?: string
  top_cve_id?: string
  /** How far an Auto-Heal fix for it has got, when there is one. */
  fix_status?: string
}

export interface VulnException {
  id: string
  cve_id: string
  device_id?: string
  software_name?: string
  reason: string
  compensating_control: string
  approved_by: string
  expires_at: string
  created_at: string
  expired: boolean
}

export interface ConditionalAccessTemplate {
  id: string
  display_name: string
  e8_control: string
  ism_control: string
  status_in_tenant: 'enforced' | 'report_only' | 'missing' | 'similar' | 'unknown'
  similar_policy?: string
  why_it_matters: string
  break_glass_safe: boolean
  graph_endpoint: string
  graph_payload: Record<string, unknown>
}

export interface DefenderCorrelationItem {
  cve_id: string
  product: string
  severity: string
  cvss: number
  defender_machines: number
  numbat_hosts_count: number
  numbat_real_risk: number
  auto_heal_available: boolean
  correlation_status: 'confirmed_both' | 'defender_only' | 'numbat_only'
  action_summary: string
}

export interface AttackPathNode {
  id: string
  type: 'entry_point' | 'vulnerability' | 'endpoint' | 'identity' | 'network' | 'crown_jewel'
  label: string
  sublabel?: string
  severity: string
  metadata?: Record<string, unknown>
}

export interface AttackPathEdge {
  from: string
  to: string
  technique_id: string
  technique_name: string
  label: string
  evidence: string
  exploitability: number
}

export interface AttackPathRemediation {
  id: string
  title: string
  kind: string
  auto_heal_ready: boolean
  action_type?: string
  winget_id?: string
  package_name?: string
  target_version?: string
  benchmark_fix_id?: string
  cve_id?: string
  target_device_id?: string
  target_hostname?: string
  e8_control?: string
  summary: string
  command_preview?: string
  /** Enough by itself. Found by running the analysis again with the fix made. */
  breaks?: boolean
}

export interface DiscoveredAttackPath {
  id: string
  title: string
  severity: 'critical' | 'high' | 'medium'
  risk_score: number
  entry_vector: 'internet' | 'webapp' | 'email' | 'lan' | 'endpoint' | 'cloud_identity'
  crown_jewel: string
  likelihood: string
  business_risk: string
  blast_radius: number
  mitre_tactics: string[]
  mitre_techniques: string[]
  affected_hosts: string[]
  nodes: AttackPathNode[]
  edges: AttackPathEdge[]
  steps: string[]
  choke_point_ids: string[]
  break_the_chain: AttackPathRemediation[]
  /** Fixes that only break the path together, when no single one is enough. */
  needs_all?: string[]
  defender_kql: string
}

export interface AttackPathChokePoint {
  id: string
  title: string
  category: string
  severity: string
  paths_broken: number
  /** Paths that need this fix together with others. */
  needed_by?: number
  risk_reduction_pct: number
  effort_level?: 'low' | 'medium' | 'high'
  quick_win?: boolean
  affected_path_ids: string[]
  affected_hosts: string[]
  remediation: AttackPathRemediation
}

export interface CrownJewelExposure {
  name: string
  total_paths: number
  critical_paths: number
  max_risk_score: number
  entry_vectors: string[]
  path_ids: string[]
}

export interface HostExposureSummary {
  hostname: string
  device_id?: string
  os?: string
  internet_facing?: boolean
  total_paths: number
  critical_paths: number
  max_risk_score: number
  entry_vectors: string[]
  crown_jewels: string[]
  path_ids: string[]
  top_choke_point_id?: string
  top_choke_point_title?: string
}

export interface AttackPathAnalysis {
  summary: {
    total_paths: number
    suppressed_paths_count?: number
    critical_paths: number
    high_paths: number
    medium_paths: number
    total_nodes: number
    total_edges: number
    entry_points_count: number
    crown_jewels_exposed: number
    top_choke_points_count: number
    aggregate_exposure_score: number
    /** What there was to look at, such as "12 endpoints". No paths only means something if this is not empty. */
    looked_at?: string[]
    generated_at: string
  }
  paths: DiscoveredAttackPath[]
  suppressed_paths?: DiscoveredAttackPath[]
  choke_points: AttackPathChokePoint[]
  crown_jewels?: CrownJewelExposure[]
  host_exposures?: HostExposureSummary[]
  graph_nodes: AttackPathNode[]
  graph_edges: AttackPathEdge[]
}

export interface AttackPathSuppression {
  id: string
  path_id: string
  path_title?: string
  reason: string
  compensating_control: string
  approved_by: string
  expires_at: string
  created_at: string
  expired: boolean
}

export interface AttackPathAssignment {
  path_id: string
  owner_email: string
  status: 'open' | 'investigating' | 'remediating' | 'verified'
  due_at: string
  notes?: string
  updated_by: string
  updated_at: string
  overdue: boolean
}

export interface AttackPathPolicy {
  include_laps_reuse_paths: boolean
  include_eol_paths: boolean
  include_spn_paths: boolean
  include_os_patch_sla_paths: boolean
  include_tls_web_paths: boolean
  include_hardware_stale_paths: boolean
  include_lan_db_paths: boolean
  include_admin_sprawl_paths: boolean
  include_shadow_lan_paths: boolean
  include_intune_drift_paths: boolean
  include_aitm_mfa_paths: boolean
  include_ransomware_blindspot_paths: boolean
  crown_jewel_tag_bonus: number
  min_risk_alert_threshold: number
}

export interface AttackPathScanRecord {
  id: string
  triggered_by: string
  targets: string[]
  total_paths: number
  critical_paths: number
  high_paths: number
  choke_points_count: number
  exposure_score: number
  path_ids: string[]
  created_at: string
}

export interface AttackPathProfile {
  id: string
  name: string
  description: string
  external_target: string
  lan_cidr: string
  owasp_url: string
  skip_dns: boolean
  sync_m365: boolean
  auto_run?: boolean
  interval_hours?: number
  max_exposure_score?: number
  max_critical_paths?: number
  last_run_at?: string
  next_run_at?: string
  created_by: string
  created_at: string
}

export interface AttackPathSimulation {
  before: AttackPathAnalysis['summary']
  after: AttackPathAnalysis['summary']
  selected_choke_point_ids: string[]
  broken_path_ids: string[]
  remaining_path_ids: string[]
  paths_broken_count: number
  exposure_reduction_points: number
  exposure_reduction_pct: number
  crown_jewels_protected: number
  recommended_auto_heal_actions: AttackPathRemediation[]
}

export interface OptimalRemediationStep {
  order: number
  choke_point: AttackPathChokePoint
  newly_broken_path_ids: string[]
  newly_broken_count: number
  cumulative_broken_count: number
  remaining_paths_count: number
  exposure_score_after: number
  cumulative_reduction_pct: number
}

export interface OptimalRemediationPlan {
  budget: number
  auto_heal_only: boolean
  starting_exposure_score: number
  ending_exposure_score: number
  total_reduction_pct: number
  total_paths_broken: number
  remaining_paths: number
  selected_choke_point_ids: string[]
  steps: OptimalRemediationStep[]
}

export interface EntryVectorSummary {
  entry_vector: string
  label: string
  total_paths: number
  critical_paths: number
  high_paths: number
  medium_paths: number
  max_risk_score: number
  crown_jewels_reached: string[]
  path_ids: string[]
}

export interface ReachabilityCell {
  entry_vector: string
  crown_jewel: string
  path_count: number
  critical_count: number
  max_risk_score: number
  top_choke_point_id?: string
  top_choke_point_title?: string
  path_ids: string[]
}

export interface AttackPathOwnerWorkload {
  owner_email: string
  total_assigned: number
  remediating_count: number
  verified_count: number
  overdue_count: number
  earliest_due_at?: string
}

export interface GlobalSearchHit {
  type: 'attack_path' | 'choke_point' | 'device' | 'vulnerability' | 'heal_job'
  id: string
  title: string
  subtitle: string
  severity?: string
  target_page: string
  filter_query?: string
}

export interface HealPreflightReport {
  command_preview: string
  matched_endpoints: number
  eligible_count: number
  read_only_skipped_count: number
  not_applicable_count: number
  stale_heartbeat_count: number
  /** Endpoints that would be changed, by group. */
  ring_breakdown: Record<string, number>
  held_because?: string
  opens_at?: string
  devices: Array<{
    device_id: string
    hostname: string
    os: string
    ring: string
    eligible: boolean
    read_only_skipped: boolean
    not_applicable: boolean
    stale_heartbeat: boolean
    reason: string
    last_seen_at: string
  }>
  estimated_cves_closed: number
  affected_cve_ids?: string[]
  attack_paths_broken_count: number
  broken_attack_path_ids?: string[]
  exposure_reduction_pct: number
  rollback_guidance: string
}
