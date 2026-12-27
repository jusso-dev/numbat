import type {
  EssentialsView,
  OSSupport,
  Attestation,
  AlertChannel,
  AlertEvent,
  AttackPathAnalysis,
  AttackPathAssignment,
  AttackPathPolicy,
  AttackPathProfile,
  AttackPathScanRecord,
  AttackPathSimulation,
  AttackPathSuppression,
  AuditEntry,
  AuditVerification,
  AuthConfig,
  BenchmarkFix,
  CVEAdvisory,
  CompliancePosture,
  ConditionalAccessTemplate,
  DashboardPayload,
  DefenderCorrelationItem,
  Device,
  Endpoint,
  EndpointProblem,
  EnrolmentToken,
  FleetSoftwareEntry,
  GlobalSearchHit,
  HealJob,
  HostExposureSummary,
  HealPolicy,
  HealPreflightReport,
  IntuneProactiveRemediation,
  CloudService,
  M365Snapshot,
  MaintenanceWindow,
  OptimalRemediationPlan,
  PSAConfig,
  PSATicket,
  Principal,
  ScanRun,
  ScanSchedule,
  VulnException,
  APIToken,
  OpenSession,
  SoftwareUpdate,
  VulnFeedStatus,
  VulnFinding,
  WingetPackage,
} from './types'

/** Sent when the server no longer accepts this browser's session. */
export const SIGNED_OUT = 'numbat:signed-out'

/** The server's messages start in lower case and have no full stop, so they can also be used inside a sentence. */
const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? '' : '.'}`

/** Sent when somebody signed in too long ago for what they want to do. Whoever handles it calls one of the two. */
export const CONFIRM_SIGN_IN = 'numbat:confirm-sign-in'
export interface ConfirmSignInDetail {
  confirmed: () => void
  notNow: () => void
}

let confirming: Promise<boolean> | null = null
/** Asks for a new sign-in, once for everything that waits for it. */
function confirmSignIn(): Promise<boolean> {
  confirming ??= new Promise<boolean>((done) => {
    const detail: ConfirmSignInDetail = { confirmed: () => done(true), notNow: () => done(false) }
    const nobodyListens = window.dispatchEvent(new CustomEvent(CONFIRM_SIGN_IN, { detail, cancelable: true }))
    if (nobodyListens) done(false)
  }).finally(() => {
    confirming = null
  })
  return confirming
}

/** Calls the server, and again if it first wants to know that the person still has their role. */
async function call(path: string, init: RequestInit): Promise<Response> {
  const resp = await fetch(path, init)
  if (resp.status !== 403) return resp
  const body = (await resp.clone().json().catch(() => null)) as { code?: string } | null
  return body?.code === 'confirm_sign_in' && (await confirmSignIn()) ? fetch(path, init) : resp
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await call(path, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  })
  if (resp.status === 401) window.dispatchEvent(new Event(SIGNED_OUT))
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`
    try {
      const errData = await resp.json()
      if (errData?.error) msg = errData.error
    } catch {
      // ignore parse errors
    }
    throw new Error(sentence(msg))
  }
  return resp.json() as Promise<T>
}

/** A file the server made, with the SHA-256 checksum that it recorded in the audit log. */
export interface ExportedFile {
  blob: Blob
  filename: string
  sha256: string
}

/** Hands a file to the browser to save. */
export function saveFile({ blob, filename }: ExportedFile) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

/** A script that installs or removes the agent. */
export interface AgentFile {
  filename: string
  platform: string
  description: string
  content: string
}

/** An agent this server hosts for endpoints to download. */
export interface HostedAgent {
  filename: string
  os: string
  arch: string
  sha256: string
  download_path: string
}

/** One thing about the server that somebody may have to fix. */
export interface HealthCheck {
  id: string
  title: string
  status: 'pass' | 'warn' | 'fail'
  detail: string
  action?: string
}

export interface DatabaseBackups {
  backups: Array<{ path: string; made_at: string; size_kib: number }>
  folder: string
  keep: number
}

export interface SettingsComparison {
  exported_at: string
  exported_by: string
  changes: Array<{ section: string; added: number; removed: number; changed: number }>
}

/** What the attack paths page shows. `matched` counts every path that matches the search. */
export interface AttackPathData {
  matched: number
  analysis: AttackPathAnalysis
  history: AttackPathScanRecord[]
  profiles?: AttackPathProfile[]
  suppressions?: AttackPathSuppression[]
  assignments?: AttackPathAssignment[]
  policy?: AttackPathPolicy
}

/** A device as Intune and the agent on it see it. */
export interface IntuneComparison {
  device_name: string
  os: string
  intune_compliance: string
  correlation_status: string
  recommended_action: string
}

export interface M365Data {
  snapshot: M365Snapshot
  intune_correlation: IntuneComparison[]
  defender_correlation?: DefenderCorrelationItem[]
}

export interface HuntingQuery {
  id: string
  title: string
  target: string
  description: string
  kql: string
}

export type AttackPathFormat = 'html' | 'markdown' | 'json' | 'navigator' | 'sarif'

async function exportFile(url: string, options?: Record<string, unknown>): Promise<ExportedFile> {
  const resp = await call(url, {
    credentials: 'include',
    ...(options && { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(options) }),
  })
  if (!resp.ok) {
    const body = (await resp.json().catch(() => null)) as { error?: string } | null
    throw new Error(sentence(body?.error ?? 'the file could not be made'))
  }
  return {
    blob: await resp.blob(),
    filename: /filename="([^"]+)"/.exec(resp.headers.get('Content-Disposition') ?? '')?.[1] ?? 'numbat-report',
    sha256: resp.headers.get('X-Numbat-SHA256') ?? '',
  }
}

export const api = {
  authConfig: () => request<AuthConfig>('/api/v1/auth/config'),
  me: () => request<{ principal: Principal }>('/api/v1/auth/me'),
  sessions: () => request<{ sessions: OpenSession[]; current: string }>('/api/v1/auth/sessions'),
  endSession: (id: string) =>
    request<{ ended: number }>(`/api/v1/auth/sessions/${encodeURIComponent(id)}?everywhere=true`, { method: 'DELETE' }),
  apiTokens: () => request<{ tokens: APIToken[] }>('/api/v1/auth/tokens'),
  createAPIToken: (body: { name: string; role: string; days: number }) =>
    request<{ token: APIToken; secret: string }>('/api/v1/auth/tokens', { method: 'POST', body: JSON.stringify(body) }),
  revokeAPIToken: (id: string) =>
    request<{ revoked: string }>(`/api/v1/auth/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  demoLogin: (identifier: string) =>
    request<{ principal: Principal; token: string }>('/api/v1/auth/demo-login', {
      method: 'POST',
      body: JSON.stringify({ identifier }),
    }),
  logout: () => request<{ status: string }>('/api/v1/auth/logout', { method: 'POST' }),

  dashboard: () => request<DashboardPayload>('/api/v1/dashboard'),
  search: (q: string) =>
    request<{ query: string; total: number; results: GlobalSearchHit[] }>(
      `/api/v1/search?q=${encodeURIComponent(q)}`,
    ),

  attackPathHosts: () =>
    request<{ hosts: HostExposureSummary[]; cves: Record<string, number> }>('/api/v1/attack-paths/hosts'),
  attackPaths: (text = '') => request<AttackPathData>(`/api/v1/attack-paths${text ? `?q=${encodeURIComponent(text)}` : ''}`),
  updateAttackPathPolicy: (policy: AttackPathPolicy) =>
    request<{ policy: AttackPathPolicy }>('/api/v1/attack-paths/policy', {
      method: 'PUT',
      body: JSON.stringify(policy),
    }),
  saveAttackPathAssignment: (payload: {
    path_id: string
    owner_email: string
    status: 'open' | 'investigating' | 'remediating' | 'verified'
    sla_days: number
    notes?: string
  }) =>
    request<{ assignment: AttackPathAssignment }>('/api/v1/attack-paths/assignments', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteAttackPathAssignment: (pathId: string) =>
    request<{ deleted: string }>(`/api/v1/attack-paths/assignments/${encodeURIComponent(pathId)}`, {
      method: 'DELETE',
    }),
  createAttackPathSuppression: (payload: {
    path_id: string
    path_title?: string
    reason: string
    compensating_control: string
    ttl_days: number
  }) =>
    request<{ suppression: AttackPathSuppression }>('/api/v1/attack-paths/suppressions', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAttackPathSuppression: (id: string) =>
    request<{ deleted: string }>(`/api/v1/attack-paths/suppressions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  saveAttackPathProfile: (payload: {
    name: string
    description?: string
    external_target?: string
    lan_cidr?: string
    owasp_url?: string
    skip_dns?: boolean
    sync_m365?: boolean
    auto_run?: boolean
    interval_hours?: number
    max_exposure_score?: number
    max_critical_paths?: number
  }) =>
    request<{ profile: AttackPathProfile }>('/api/v1/attack-paths/profiles', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAttackPathProfile: (id: string) =>
    request<{ deleted: string }>(`/api/v1/attack-paths/profiles/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  scanAttackPaths: (payload: {
    external_target?: string
    lan_cidr?: string
    owasp_url?: string
    skip_dns?: boolean
    re_evaluate_vulns?: boolean
    sync_m365?: boolean
  }) =>
    request<{
      scan_record: AttackPathScanRecord
      analysis: AttackPathAnalysis
      history: AttackPathScanRecord[]
      scans_executed: number
      warnings: string[]
      diff: { new_path_ids: string[]; broken_path_ids: string[] }
    }>('/api/v1/attack-paths/scan', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  simulateAttackPaths: (chokePointIds: string[]) =>
    request<{ simulation: AttackPathSimulation }>('/api/v1/attack-paths/simulate', {
      method: 'POST',
      body: JSON.stringify({ choke_point_ids: chokePointIds }),
    }),
  optimizeAttackPaths: (budget = 5, autoHealOnly = false) =>
    request<{ plan: OptimalRemediationPlan; simulation: AttackPathSimulation }>(
      '/api/v1/attack-paths/optimize',
      {
        method: 'POST',
        body: JSON.stringify({ budget, auto_heal_only: autoHealOnly }),
      },
    ),
  planAttackPathRemediations: (chokePointIds: string[], dryRun = true) =>
    request<{
      created_jobs: HealJob[]
      manual_actions: Array<{ id: string; title: string; kind: string; summary: string }>
      warnings: string[]
      simulation: AttackPathSimulation
      dry_run: boolean
    }>('/api/v1/attack-paths/plan-remediations', {
      method: 'POST',
      body: JSON.stringify({ choke_point_ids: chokePointIds, dry_run: dryRun }),
    }),
  exportAttackPaths: (format: AttackPathFormat) => exportFile(`/api/v1/attack-paths/export?format=${format}`),
  pathRunbook: (id: string) => exportFile(`/api/v1/attack-paths/${encodeURIComponent(id)}/runbook`),
  changeRequest: (fixes: string[]) => exportFile('/api/v1/attack-paths/cab-pack', { choke_point_ids: fixes }),
  workItems: (fixes: string[], target: 'ado' | 'jira') => exportFile(`/api/v1/attack-paths/work-items?target=${target}`, { choke_point_ids: fixes, target }),

  devices: () => request<{ devices: Endpoint[] }>('/api/v1/devices'),
  deviceDetail: (id: string) =>
    request<{ device: Device; problems: EndpointProblem[]; updates: SoftwareUpdate[]; os_support?: OSSupport; update_command?: string; older_records: Array<{ id: string; hostname: string; last_seen_at: string }> }>(`/api/v1/devices/${encodeURIComponent(id)}`),
  updateDevice: (
    id: string,
    body: Partial<{
      rollout_ring: string
      auto_heal_permitted: boolean
      internet_facing: boolean
      domains: string[]
      criticality: string
      tags: string[]
    }>,
  ) =>
    request<{ device: Device }>(`/api/v1/devices/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  bulkUpdateDevices: (payload: {
    device_ids: string[]
    rollout_ring?: string
    auto_heal_permitted?: boolean
    add_tag?: string
    remove_tag?: string
    add_domain?: string
    remove_domain?: string
  }) =>
    request<{ updated: number; updated_ids: string[]; not_found_ids: string[] }>('/api/v1/devices/bulk-update', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  joinOlderRecords: (id: string) => request<{ joined: number }>(`/api/v1/devices/${encodeURIComponent(id)}/join-older`, { method: 'POST' }),
  deleteDevice: (id: string) =>
    request<{ deleted: string; hostname: string }>(`/api/v1/devices/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  softwareCatalogue: () =>
    request<{
      items: FleetSoftwareEntry[]
      total_packages: number
      eol_packages: number
      vulnerable_packages: number
    }>('/api/v1/software'),
  softwareList: () => exportFile('/api/v1/software/sbom'),
  deviceSoftwareList: (id: string) => exportFile(`/api/v1/devices/${encodeURIComponent(id)}/sbom`),
  deviceReport: (id: string) => exportFile(`/api/v1/devices/${encodeURIComponent(id)}/report`),

  vulns: (filter: URLSearchParams) => request<{ findings: VulnFinding[]; total: number }>(`/api/v1/vulns?${filter.toString()}`),
  exportVulns: (filter: URLSearchParams) => exportFile(`/api/v1/vulns/export?${filter.toString()}`),
  softwareUpdates: () => request<{ updates: SoftwareUpdate[] }>('/api/v1/vulns/updates'),
  reassessVulns: () =>
    request<{ matched_findings?: number }>('/api/v1/vulns/sync', { method: 'POST', body: JSON.stringify({}) }),
  startFeedDownload: () =>
    request<{ sync: VulnFeedStatus['sync'] }>('/api/v1/vulns/sync', {
      method: 'POST',
      body: JSON.stringify({ allow_online: true }),
    }),
  vulnFeedStatus: () => request<VulnFeedStatus>('/api/v1/vulns/feeds?cve=none'),
  advisory: async (cve: string) => {
    const res = await request<VulnFeedStatus>(`/api/v1/vulns/feeds?cve=${encodeURIComponent(cve)}`)
    return res.advisories[0] as CVEAdvisory | undefined
  },
  importDataset: (file: Blob) =>
    request<{ advisories: number; generated_at: string }>('/api/v1/vulns/dataset', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/gzip' },
      body: file,
    }),
  createCustomAdvisory: (payload: {
    cve_id: string
    title: string
    description?: string
    affected_product: string
    product_key?: string
    version_lt: string
    fixed_version: string
    winget_id?: string
    cvss_score: number
    in_kev: boolean
    artex_exploited?: boolean
  }) =>
    request<{ advisory: CVEAdvisory; matched_findings: number }>('/api/v1/vulns/advisories', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  vulnExceptions: () => request<{ exceptions: VulnException[] }>('/api/v1/vulns/exceptions'),
  createVulnException: (decision: { cve_id: string; device_id?: string; reason: string; compensating_control: string; ttl_days: number }) =>
    request<{ exception: VulnException }>('/api/v1/vulns/exceptions', { method: 'POST', body: JSON.stringify(decision) }),
  deleteVulnException: (id: string) =>
    request<{ deleted: string }>(`/api/v1/vulns/exceptions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  healCatalogues: () =>
    request<{
      winget_packages: WingetPackage[]
      benchmark_fixes: BenchmarkFix[]
      signing_public_key_b64: string
      winget_ecosystem_note: string
    }>('/api/v1/heal/catalogues'),
  attest: (payload: {
    controls: string[]
    outcome: string
    statement: string
    evidence_ref?: string
    valid_days: number
  }) =>
    request<{ attestations: Attestation[] }>('/api/v1/compliance/attestations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  healPolicies: () => request<{ policies: HealPolicy[] }>('/api/v1/heal/policies'),
  saveHealPolicy: (policy: Omit<HealPolicy, 'id' | 'created_by'>) =>
    request<{ policy: HealPolicy }>('/api/v1/heal/policies', { method: 'POST', body: JSON.stringify(policy) }),
  deleteHealPolicy: (id: string) =>
    request<unknown>(`/api/v1/heal/policies/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  healJobs: () =>
    request<{ jobs: HealJob[]; simulation_enabled?: boolean; self_approval_allowed?: boolean }>('/api/v1/heal/jobs'),
  changeRecord: (id: string) => exportFile(`/api/v1/heal/jobs/${encodeURIComponent(id)}/evidence`),
  createHealJob: (payload: Record<string, unknown>) =>
    request<{ job: HealJob }>('/api/v1/heal/jobs', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  preflightHealJob: (payload: Record<string, unknown>) =>
    request<{ preflight: HealPreflightReport }>('/api/v1/heal/jobs/preflight', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  approveHealJob: (
    id: string,
    // `fingerprint` came with the request, so that only what the approver saw can be approved.
    decision: { reason: string; fingerprint?: string; changeTicketId?: string; outsideWindow?: boolean; selfApproval?: boolean },
  ) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
      body: JSON.stringify({
        reason: decision.reason,
        fingerprint: decision.fingerprint,
        force_outside_window: decision.outsideWindow ?? false,
        self_approval: decision.selfApproval ?? false,
        change_ticket_id: decision.changeTicketId?.trim() || undefined,
      }),
    }),
  rejectHealJob: (id: string, reason: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/reject`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  cancelHealJob: (id: string, reason: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  pauseHealJob: (id: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/pause`, { method: 'POST', body: '{}' }),
  resumeHealJob: (id: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/resume`, {
      method: 'POST',
    }),
  retryFailedHealTasks: (id: string) =>
    request<{ job: HealJob; retried_count: number }>(
      `/api/v1/heal/jobs/${encodeURIComponent(id)}/retry-failed`,
      { method: 'POST' },
    ),
  promoteHealRing: (id: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/promote`, {
      method: 'POST',
    }),
  promoteWithoutProof: (id: string, reason: string) =>
    request<{ job: HealJob }>(`/api/v1/heal/jobs/${encodeURIComponent(id)}/promote-without-proof`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  simulateHealRing: (id: string, injectFailure: boolean) =>
    request<{ job: HealJob; processed: number; psa_tickets: PSATicket[] }>(
      `/api/v1/heal/jobs/${encodeURIComponent(id)}/simulate-ring`,
      {
        method: 'POST',
        body: JSON.stringify({ inject_failure: injectFailure }),
      },
    ),
  maintenanceWindows: () => request<{ windows: MaintenanceWindow[] }>('/api/v1/heal/windows'),
  saveMaintenanceWindow: (payload: Omit<MaintenanceWindow, 'id' | 'active_now'> & { id?: string }) =>
    request<{ window: MaintenanceWindow }>('/api/v1/heal/windows', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteMaintenanceWindow: (id: string) =>
    request<unknown>(`/api/v1/heal/windows/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  psaOverview: () => request<{ configs: PSAConfig[]; tickets: PSATicket[] }>('/api/v1/heal/psa'),
  savePSAConfig: (payload: {
    provider: string
    name: string
    endpoint_url: string
    project_key: string
    user: string
    secret: string
    enabled: boolean
    auto_create_on_failure: boolean
  }) => request<{ config: PSAConfig }>('/api/v1/heal/psa', { method: 'POST', body: JSON.stringify(payload) }),
  deletePSAConfig: (id: string) =>
    request<{ id: string }>(`/api/v1/heal/psa/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testPSA: (id: string) =>
    request<{ ticket: PSATicket }>('/api/v1/heal/psa/test', { method: 'POST', body: JSON.stringify({ config_id: id }) }),
  retryTicket: (id: string) =>
    request<unknown>(`/api/v1/heal/psa/tickets/${encodeURIComponent(id)}/retry`, { method: 'POST' }),

  scans: () => request<{ scans: ScanRun[] }>('/api/v1/scans'),
  runScan: (kind: ScanRun['scan_type'], target: string) =>
    request<{ scan: ScanRun }>(`/api/v1/scans/${kind}`, { method: 'POST', body: JSON.stringify({ target }) }),
  forgetScans: (kind: ScanRun['scan_type'], target: string) =>
    request<unknown>(`/api/v1/scans?${new URLSearchParams({ type: kind, target }).toString()}`, { method: 'DELETE' }),
  scanSchedules: () => request<{ schedules: ScanSchedule[] }>('/api/v1/scans/schedules'),
  saveScanSchedule: (schedule: Partial<ScanSchedule>) =>
    request<{ schedule: ScanSchedule }>('/api/v1/scans/schedules', { method: 'POST', body: JSON.stringify(schedule) }),
  deleteScanSchedule: (id: string) =>
    request<unknown>(`/api/v1/scans/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  cloud: () => request<{ services: CloudService[] }>('/api/v1/cloud'),
  cloudCSV: () => exportFile('/api/v1/cloud?format=csv'),
  readCloud: () => request<{ services: CloudService[] }>('/api/v1/cloud/sync', { method: 'POST' }),
  m365: () => request<M365Data>('/api/v1/m365'),
  m365ChecksCSV: () => exportFile('/api/v1/m365?format=checks-csv'),
  syncM365: () => request<M365Data>('/api/v1/m365/sync', { method: 'POST' }),
  m365CATemplates: () => request<{ templates: ConditionalAccessTemplate[] }>('/api/v1/m365/ca-templates'),
  policyScript: () => exportFile('/api/v1/m365/ca-templates?format=ps1'),
  defenderComparison: () => exportFile('/api/v1/m365?format=defender-csv'),

  compliance: () => request<CompliancePosture>('/api/v1/compliance'),
  exportComplianceCSV: async (framework: string, status?: string) => {
    const qs = new URLSearchParams()
    if (framework) qs.set('framework', framework)
    if (status && status !== 'all') qs.set('status', status)
    const resp = await fetch(`/api/v1/compliance/export?${qs.toString()}`, {
      credentials: 'include',
    })
    if (!resp.ok) throw new Error(`Compliance CSV export failed (HTTP ${resp.status})`)
    return resp.blob()
  },
  essentials: () => request<EssentialsView>('/api/v1/compliance/essentials'),
  rateEssentials: (payload: { action: string; domain: string; rating: string; statements: string[]; reason: string; evidence_ref: string; valid_days: number }) =>
    request<EssentialsView>('/api/v1/compliance/essentials/ratings', { method: 'POST', body: JSON.stringify(payload) }),
  kqlHuntingPack: () => request<{ queries: HuntingQuery[] }>('/api/v1/compliance/kql'),
  huntingPack: () => exportFile('/api/v1/compliance/kql?format=kql'),
  report: (format: 'html' | 'csv' | 'json', options: Record<string, unknown>) => exportFile(`/api/v1/reports?format=${format}`, options),
  evidencePack: (options: Record<string, unknown>) => exportFile('/api/v1/reports/evidence-pack', options),

  intuneTokens: () => request<{ tokens: EnrolmentToken[] }>('/api/v1/intune/tokens'),
  createIntuneToken: (payload: {
    name: string
    default_ring: string
    allow_auto_heal: boolean
    ttl_days: number
    max_uses: number
  }) =>
    request<{ token: EnrolmentToken; plaintext_token: string }>('/api/v1/intune/tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeIntuneToken: (id: string) =>
    request<{ id: string; revoked: boolean }>(`/api/v1/intune/tokens/${encodeURIComponent(id)}/revoke`, {
      method: 'POST',
    }),
  agentScripts: (payload: Record<string, unknown>) =>
    request<{ files: AgentFile[] }>('/api/v1/intune/bundle', { method: 'POST', body: JSON.stringify(payload) }),
  agentPackage: (payload: Record<string, unknown>) => exportFile('/api/v1/intune/bundle?format=zip', payload),
  intuneProactiveRemediations: () =>
    request<{ packs: IntuneProactiveRemediation[] }>('/api/v1/intune/proactive-remediations'),
  intuneBinaries: () => request<{ binaries: HostedAgent[] }>('/api/v1/intune/binaries'),

  auditList: (filter: URLSearchParams) => request<{ entries: AuditEntry[]; total: number }>(`/api/v1/audit?${filter.toString()}`),
  auditVerify: () => request<AuditVerification>('/api/v1/audit/verify', { method: 'POST' }),
  settings: () => request<Record<string, unknown>>('/api/v1/settings'),
  rotateSigningKey: () =>
    request<{
      signing_public_key_b64: string
      previous_signing_public_key_b64: string
      rotated_at: string
    }>('/api/v1/settings/rotate-signing-key', { method: 'POST' }),
  settingsCopy: () => exportFile('/api/v1/settings/copy', {}),
  compareSettings: (copy: string) => request<SettingsComparison>('/api/v1/settings/compare', { method: 'POST', body: copy }),
  healthChecks: () => request<{ checks: HealthCheck[] }>('/api/v1/settings/health'),
  databaseBackups: () => request<DatabaseBackups>('/api/v1/settings/database-backups'),
  backUpDatabase: () => request<unknown>('/api/v1/settings/database-backups', { method: 'POST' }),
  checkFile: (sha256: string) => request<{ known: boolean; made_by: string; made_at: string }>(`/api/v1/audit/files/${sha256}`),

  alerts: () => request<{ channels: AlertChannel[]; events: AlertEvent[] }>('/api/v1/alerts'),
  alertPreview: (provider: 'teams' | 'webhook', eventType: string) =>
    request<{
      provider: 'teams' | 'webhook'
      event_type: string
      content_type: string
      signature_header: string
      sample_signature_demo_only: string
      payload: Record<string, unknown>
    }>(
      `/api/v1/alerts/preview?provider=${encodeURIComponent(provider)}&event_type=${encodeURIComponent(eventType)}`,
    ),
  saveAlertChannel: (payload: {
    provider: 'teams' | 'webhook'
    name: string
    endpoint_url: string
    event_types: string[]
    enabled: boolean
  }) =>
    request<{ channel: AlertChannel }>('/api/v1/alerts/channels', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAlertChannel: (id: string) =>
    request<{ deleted: string }>(`/api/v1/alerts/channels/${id}`, { method: 'DELETE' }),
  testAlert: (channelId: string) =>
    request<{ events: AlertEvent[] }>('/api/v1/alerts/test', { method: 'POST', body: JSON.stringify({ channel_id: channelId }) }),
  retryAlert: (id: string) =>
    request<unknown>(`/api/v1/alerts/events/${encodeURIComponent(id)}/retry`, { method: 'POST' }),
}

export function formatShortDate(iso?: string): string {
  if (!iso) return 'N/A'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('en-AU', {
    day: '2-digit',
    month: 'short',
    hour: 'numeric',
    minute: '2-digit',
  })
}
