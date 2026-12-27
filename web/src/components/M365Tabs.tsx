import { ChevronRight } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { api, saveFile, type HuntingQuery, type IntuneComparison } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import type { ConditionalAccessTemplate, DefenderCorrelationItem, M365Snapshot } from '../lib/types'
import { CopyButton } from './Copyable'
import { isCovered, NotRead } from './M365Coverage'
import { StatusBadge } from './ui'
import { button } from './styles'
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

/** What should be true of the tenant. What is not comes first, with what to do about it. */
export function Checks({ snap }: { snap: M365Snapshot }) {
  const rank = { critical: 0, high: 1, medium: 2, low: 3 } as Record<string, number>
  const failed = snap.findings.filter((f) => f.status === 'fail').sort((a, b) => rank[a.severity] - rank[b.severity])
  const passed = snap.findings.filter((f) => f.status === 'pass')
  return (
    <div className="space-y-8 text-sm">
      {failed.length === 0 ? (
        <p className="text-ink-2">Everything Numbat could check is as it should be.</p>
      ) : (
        <ul className="panel-list">
          {failed.map((f) => (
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
      )}
      {passed.length > 0 && (
        <details>
          <summary className="cursor-pointer font-medium text-ink">{plural(passed.length, 'check passes', 'checks pass')}</summary>
          <ul className="mt-3 panel-list">
            {passed.map((f) => (
              <li key={f.check_id + f.title} className="py-2.5">
                <p className="text-ink">{f.title}</p>
                <p className="mt-0.5 text-ink-2">{f.current_value}</p>
              </li>
            ))}
          </ul>
        </details>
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
  const apps = (snap.service_principals ?? []).filter((a) => a.credential_type === 'client_secret')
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

      <Section title="Apps with a secret" about="A secret works for anyone who finds it, without MFA. A managed identity has none to find.">
        {!isCovered(snap.coverage, 'app_credentials') ? <NotRead coverage={snap.coverage} area="app_credentials" /> : apps.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">No app with wide permissions uses a secret.</p>
        ) : (
          <Table head={['App', 'What it can do', 'Age of the secret', 'Owner']}>
            {apps.map((a) => (
              <tr key={a.app_id}>
                <td>
                  <span className="text-ink">{a.display_name}</span>
                  <span className="block break-all text-xs text-muted">{a.app_id}</span>
                </td>
                <td data-label="Can">
                  {a.tier0_escalation && <span className={`block ${bad}`}>Can take over the tenant</span>}
                  <span className="break-words">{a.high_privilege_permissions.join(', ')}</span>
                </td>
                <td data-label="Age of the secret">{plural(a.secret_age_days, 'day')}</td>
                <td data-label="Owner" className="max-lg:break-all lg:whitespace-nowrap">{a.owner_email || 'Nobody'}</td>
              </tr>
            ))}
          </Table>
        )}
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
  return (
    <div className="space-y-10">
      <Section
        title="Intune and the Numbat agent"
        about={isCovered(snap.coverage, 'intune') ? `${snap.intune.compliant_count} of ${plural(snap.intune.total_devices, 'managed device')} meet your Intune rules. These need a look.` : undefined}
      >
        {!isCovered(snap.coverage, 'intune') ? <NotRead coverage={snap.coverage} area="intune" /> : attention.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">None. Intune and the agents agree about every device.</p>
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
