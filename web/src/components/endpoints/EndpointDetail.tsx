import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { ArrowLeft, X } from 'lucide-react'
import { api, saveFile, type ExportedFile } from '../../lib/api'
import { ago, dayText, dueText, formatNumber, plural, systemName } from '../../lib/format'
import { GROUPS, GROUP_NAME, type FixRequest, FIX_STATUS } from '../../lib/heal'
import type { Device, HostExposureSummary, Principal, SoftwareUpdate } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { Copyable } from '../Copyable'
import { button, field, reason } from '../paths/PathDetail'
import { instruction } from '../UpdateList'
import { DOMAINS, IMPORTANT, importantFor } from './EndpointList'
import { Loading } from '../Loading'
import { openAddress } from '../../lib/address'
import { link, dangerButton } from '../styles'
import { scrollable } from '../../lib/scrollable'

type Detail = Awaited<ReturnType<typeof api.deviceDetail>>

function Section({ title, about, children }: { title: string; about?: string; children: ReactNode }) {
  return (
    <section>
      <h4 className="text-base font-semibold text-ink">{title}</h4>
      {about && <p className="mt-1 text-ink-2">{about}</p>}
      <div className="mt-3">{children}</div>
    </section>
  )
}


/** Everything about one endpoint: what is wrong, what to do about it, and who may change it. */
export function EndpointDetail({
  id,
  paths,
  principal,
  onBack,
  onOpenPaths,
  onPlanFix,
  onChanged,
  onRemoved,
}: {
  id: string
  paths?: HostExposureSummary
  principal: Principal
  onBack: () => void
  onOpenPaths?: (host: string) => void
  onPlanFix?: (fix: FixRequest) => void
  onChanged: () => Promise<void>
  onRemoved: (hostname: string) => Promise<void>
}) {
  const [detail, setDetail] = useState<Detail | null>(null)
  const [problem, setProblem] = useState('')
  const heading = useRef<HTMLHeadingElement>(null)
  const load = useCallback(async () => setDetail(await api.deviceDetail(id)), [id])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(reason(e)))
  }, [load])
  const loaded = detail !== null
  useEffect(() => {
    if (loaded) heading.current?.focus()
  }, [loaded])

  const attempt = async (work: () => Promise<unknown>) => {
    setProblem('')
    try {
      await work()
    } catch (e) {
      setProblem(reason(e))
    }
  }
  const download = (file: () => Promise<ExportedFile>) => void attempt(async () => saveFile(await file()))

  const back = (
    <button type="button" onClick={onBack} className="inline-flex items-center gap-1.5 text-sm font-medium text-accent hover:underline">
      <ArrowLeft aria-hidden className="h-4 w-4" /> All endpoints
    </button>
  )
  if (!detail) return <div className="space-y-4">{back}{problem ? <p role="alert" className="text-sm text-critical">{problem}</p> : <Loading />}</div>

  const { device: d, problems, updates } = detail
  const older = detail.older_records ?? []
  const command = detail.update_command
  const can = (p: string) => principal.permissions.includes(p)
  const target = { id: d.id, hostname: d.hostname }
  const change = (patch: Parameters<typeof api.updateDevice>[1]) =>
    attempt(async () => {
      await api.updateDevice(d.id, patch)
      await Promise.all([load(), onChanged()])
    })
  const plan = can('heal:plan') ? onPlanFix : undefined

  return (
    <div className="space-y-8 text-sm text-ink-2">
      <div>
        {back}
        <h1 ref={heading} tabIndex={-1} className="mt-3 text-2xl font-semibold text-ink outline-none">{d.hostname}</h1>
        <p className="mt-1">
          {systemName(d)}, {d.hardware.manufacturer} {d.hardware.model}. Last checked in {ago(d.last_seen_at).toLowerCase()}.
        </p>
        <div className="mt-4 flex flex-wrap gap-2">
          {paths && onOpenPaths && (
            <button type="button" onClick={() => onOpenPaths(d.hostname)} className={button}>See its {plural(paths.total_paths, 'attack path')}</button>
          )}
          {can('reports:export') && (
            <>
              <button type="button" onClick={() => download(() => api.deviceReport(d.id))} className={button}>Download a report</button>
              <button type="button" onClick={() => download(() => api.deviceSoftwareList(d.id))} className={button}>Download its software list</button>
            </>
          )}
        </div>
        {problem && <p role="alert" className="mt-4 text-critical">{problem}</p>}
      </div>

      {older.length > 0 && (
        <div className="panel flex flex-wrap items-start justify-between gap-x-8 gap-y-3 p-5">
          <div className="min-w-0 flex-1 basis-80">
            <h2 className="text-base font-semibold text-ink">It enrolled again</h2>
            <p className="mt-1">
              {older.length === 1
                ? `An older record of this computer${older[0].hostname === d.hostname ? '' : `, called ${older[0].hostname},`} last reported ${ago(older[0].last_seen_at).toLowerCase()}. Until they are joined, it is counted twice.`
                : `${formatNumber(older.length)} older records of this computer are still here, so it is counted ${formatNumber(older.length + 1)} times.`}
            </p>
          </div>
          {can('settings:manage') && (
            <ConfirmButton
              label={older.length === 1 ? 'Join the records' : 'Join them all'}
              title={`Join the older ${older.length === 1 ? 'record' : 'records'} of ${d.hostname}?`}
              confirm="Join"
              className={button}
              onConfirm={() => attempt(async () => { await api.joinOlderRecords(d.id); await Promise.all([load(), onChanged()]) })}
            >
              <p>This record takes over the tags, group, patch deadlines, accepted risks and history. The older one is removed, along with any fix that has not run yet.</p>
              <p>Only do this if you know the computer was set up again. An agent reports its own serial number, so Numbat cannot prove that they are the same.</p>
            </ConfirmButton>
          )}
        </div>
      )}

      <Section title="What is wrong">
        {problems.length === 0 ? (
          <p>{updates.length > 0 ? 'Only the software below.' : 'Nothing that Numbat checks for.'}</p>
        ) : (
          <ul className="panel-list">
            {problems.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-2.5">
                <span>
                  <span className={p.serious ? 'font-medium text-critical' : ''}>{p.text}</span>
                  {p.by_hand && <span className="block text-muted">Auto-Heal cannot do this here: {p.by_hand}.</span>}
                </span>
                {p.fix_id && plan && (
                  <button type="button" aria-label={`Fix with Auto-Heal: ${p.text}`} onClick={() => plan({ action_type: 'benchmark_fix', benchmark_fix_id: p.fix_id, device: target })} className={button}>
                    Fix with Auto-Heal
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {detail.os_support?.status === 'ended' && detail.os_support.note && <p className="mt-2 text-muted">{detail.os_support.note}</p>}
      </Section>

      <Section title="What to update or remove">
        {command && updates.some((u) => u.kind === 'application' || u.kind === 'operating_system') && (
          <div className="mb-4 max-w-xl">
            <Copyable label="To install every update at once, run this on it:" text={command} />
          </div>
        )}
        {updates.length === 0 ? (
          <p>{d.unchecked ? 'Its system could not be checked for vulnerabilities.' : 'No known vulnerability in what is installed.'}</p>
        ) : (
          <div ref={scrollable('Updates to install')} className="panel relative overflow-x-auto">
            <table className="data-table lg:min-w-[44rem]">
              <thead>
                <tr>
                  <th scope="col">Software</th>
                  <th scope="col">Installed</th>
                  <th scope="col">Vulnerabilities</th>
                  <th scope="col">Due</th>
                  <th><span className="sr-only">Fix</span></th>
                </tr>
              </thead>
              <tbody>
                {updates.map((u) => <UpdateRow key={u.key} u={u} onPlan={plan && ((fix) => plan({ ...fix, device: target }))} />)}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <SetUp d={d} canWrite={can('devices:write')} change={change}>
        {can('settings:manage') && (
          <ConfirmButton
            label="Remove this endpoint"
            title={`Remove ${d.hostname}?`}
            confirm="Remove it"
            className={dangerButton}
            onConfirm={() => attempt(async () => { await api.deleteDevice(d.id); await onRemoved(d.hostname) })}
          >
            <p>Numbat forgets its software, vulnerabilities and history. If its agent is still installed, it stops reporting until you enrol it again.</p>
          </ConfirmButton>
        )}
      </SetUp>

      <About d={d} />
    </div>
  )
}

function UpdateRow({ u, onPlan }: { u: SoftwareUpdate; onPlan?: (fix: FixRequest) => void }) {
  const here = u.endpoints[0]
  const automatic = u.kind === 'remove' || (u.kind === 'application' && Boolean(u.winget_id))
  return (
    <tr>
      <th scope="row" className="font-normal">
        <span className="font-medium text-ink">{u.software}</span>
        <p className="text-ink-2">{instruction(u)}</p>
        {automatic && u.by_hand && <p className="text-muted">Auto-Heal cannot do this here: {u.by_hand}.</p>}
      </th>
      <td data-label="Installed">{here.installed || 'Unknown'}</td>
      <td data-label="Vulnerabilities">
        {formatNumber(here.cves)}
        {here.exploited > 0 && <p className="text-critical">{formatNumber(here.exploited)} used in attacks</p>}
      </td>
      <td data-label="Due" className={here.overdue ? 'text-critical' : ''}>{here.in_progress ? 'Fixed, waiting for it to confirm' : dueText(here.due_at, here.overdue)}</td>
      <td className="text-right">
        {u.fix_status && <button type="button" onClick={() => openAddress('/auto-heal')} className={link}>{FIX_STATUS[u.fix_status]}</button>}
        {automatic && onPlan && !u.fix_status && !u.by_hand && (
          <button
            type="button"
            aria-label={`Fix with Auto-Heal: ${u.software}`}
            onClick={() =>
              onPlan({
                action_type: u.kind === 'remove' ? 'app_uninstall' : 'winget_upgrade',
                package_id: u.winget_id,
                package_name: u.installed_name,
                target_version: u.kind === 'remove' ? undefined : u.update_to,
              })
            }
            className={`whitespace-nowrap ${button}`}
          >
            Fix with Auto-Heal
          </button>
        )}
      </td>
    </tr>
  )
}

function Tags({ label, help, tags, prefix, canWrite, onChange }: { label: string; help: string; tags: string[]; prefix: string; canWrite: boolean; onChange: (tags: string[]) => Promise<void> }) {
  const [text, setText] = useState('')
  const mine = tags.filter((t) => (prefix ? t.startsWith(prefix) : !t.startsWith(IMPORTANT)))
  const show = (t: string) => (prefix ? importantFor([t])[0] : t)
  const add = async (e: React.FormEvent) => {
    e.preventDefault()
    const tag = prefix + text.trim().toLowerCase().replace(/\s+/g, '-')
    if (!tags.includes(tag)) await onChange([...tags, tag])
    setText('')
  }
  return (
    <div>
      <p className="font-medium text-ink">{label}</p>
      <p className="text-muted">{help}</p>
      {mine.length > 0 && (
        <ul className="mt-2 flex flex-wrap gap-2">
          {mine.map((t) => (
            <li key={t} className="inline-flex items-center gap-1 rounded-md bg-paper-2 px-2.5 py-1 text-ink">
              {show(t)}
              {canWrite && (
                <button type="button" aria-label={`Remove ${show(t)}`} onClick={() => void onChange(tags.filter((x) => x !== t))} className="rounded p-0.5 text-muted hover:bg-paper-3 hover:text-ink">
                  <X aria-hidden className="h-3.5 w-3.5" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {mine.length === 0 && !canWrite && <p className="mt-1">None</p>}
      {canWrite && (
        <form onSubmit={(e) => void add(e)} className="mt-2 flex max-w-sm items-end gap-2">
          <input required aria-label={label} value={text} onChange={(e) => setText(e.target.value)} className={field} />
          <button type="submit" className={button}>Add</button>
        </form>
      )}
    </div>
  )
}

function SetUp({ d, canWrite, change, children }: { d: Device; canWrite: boolean; change: (patch: Parameters<typeof api.updateDevice>[1]) => Promise<void>; children: ReactNode }) {
  const tags = d.tags ?? []
  const domains = d.domains ?? []
  // Each click sends the whole choice, so the next one has to wait until the last one is back.
  const [saving, setSaving] = useState(false)
  const choose = async (id: string, on: boolean) => {
    setSaving(true)
    await change({ domains: on ? [...domains, id] : domains.filter((x) => x !== id) })
    setSaving(false)
  }
  return (
    <Section title="Settings">
      <div className="space-y-6 rounded-lg border border-rule bg-surface p-5">
        <div className="grid gap-5 sm:grid-cols-2">
          <label className="block font-medium text-ink">
            Group
            <select value={d.rollout_ring} disabled={!canWrite} onChange={(e) => void change({ rollout_ring: e.target.value })} className={`${field} font-normal`}>
              {GROUPS.map((g) => <option key={g} value={g}>{GROUP_NAME[g]}</option>)}
            </select>
            <span className="mt-1 block font-normal text-muted">Canary endpoints get each fix first, then pilot, then everyone else.</span>
          </label>
          <div className="space-y-3">
            {d.os === 'windows' ? (
              <label className="flex items-start gap-2">
                <input type="checkbox" className="mt-1" checked={d.auto_heal_permitted} disabled={!canWrite} onChange={(e) => void change({ auto_heal_permitted: e.target.checked })} />
                <span>
                  Allow Auto-Heal to change it
                  {!d.auto_heal_opt_in && <span className="block text-muted">Its agent was installed as read-only, so it refuses fixes either way. Install it again with fixes allowed to change that.</span>}
                  {d.security_posture.winget_problem && (
                    <span className="block text-muted">
                      Winget {d.security_posture.winget_problem === 'missing' ? 'is not installed on it' : 'does not start on it'}, so Auto-Heal can change its settings and not its apps.
                    </span>
                  )}
                </span>
              </label>
            ) : (
              <p>Auto-Heal only changes Windows endpoints, so install updates here with your own tools.</p>
            )}
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1" checked={d.internet_facing} disabled={!canWrite} onChange={(e) => void change({ internet_facing: e.target.checked })} />
              <span>
                It can be reached from the internet
                <span className="block text-muted">Its vulnerabilities then count as more urgent.</span>
              </span>
            </label>
          </div>
        </div>
        <div className="grid gap-5 sm:grid-cols-2">
          <Tags label="Important for" help="What an attacker would gain here, such as payroll. Attack paths look for ways to reach it." tags={tags} prefix={IMPORTANT} canWrite={canWrite} onChange={(t) => change({ tags: t })} />
          <Tags label="Other tags" help="Anything that helps you find it, such as a team or a site." tags={tags} prefix="" canWrite={canWrite} onChange={(t) => change({ tags: t })} />
        </div>
        <fieldset>
          <legend className="font-medium text-ink">Domains in ASD Essentials</legend>
          <p className="text-muted">
            What it is used for. An endpoint can be in more than one.{!d.domains_chosen && ' Numbat goes by the kind of system until you change one.'}
          </p>
          <div className="mt-2 grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {DOMAINS.map(([id, name]) => (
              <label key={id} className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={domains.includes(id)}
                  disabled={!canWrite || saving}
                  onChange={(e) => void choose(id, e.target.checked)}
                />
                {name}
              </label>
            ))}
          </div>
        </fieldset>
        {children && <div>{children}</div>}
      </div>
    </Section>
  )
}

const onOff = (on: boolean) => (on ? 'On' : 'Off')

function About({ d }: { d: Device }) {
  const p = d.security_posture
  const software = d.software ?? []
  const met = d.benchmarks.filter((b) => b.passed).length
  const read = (section: string, value: string) => (p.failed_sections?.includes(section) ? 'Could not be read' : value)
  const facts: Array<[string, ReactNode]> = [
    ['Address', d.fqdn ? `${d.ip_address}, ${d.fqdn}` : d.ip_address],
    ['Serial number', d.hardware.serial_number || 'Not reported'],
    ['Antivirus', read('antivirus', p.av_product ? `${p.av_product}, ${p.av_realtime_protection ? 'watching all the time' : 'not watching'}` : 'Not reported')],
    ['Disk encryption', read('encryption', p.disk_encrypted ? p.encryption_method : 'Off')],
    ['Firewall', read('firewall', onOff(p.firewall_enabled))],
    ...(d.os === 'windows' ? ([['Secure Boot', read('hardware', onOff(d.hardware.secure_boot))], ['TPM', read('hardware', d.hardware.tpm_version || 'None')]] as Array<[string, ReactNode]>) : []),
    ['Administrators', d.local_admins.length > 0 ? d.local_admins.join(', ') : 'Not reported'],
    [
      'Open ports',
      p.listening_ports && p.listening_ports.length > 0 ? (
        <ul>
          {p.listening_ports.map((s) => (
            <li key={`${s.protocol}-${s.bind_address}-${s.port}`}>
              {s.port} {s.protocol.toUpperCase()}{s.process_name && `, ${s.process_name}`}, {s.exposure === 'all_interfaces' ? 'open to the network' : 'only from this endpoint'}
            </li>
          ))}
        </ul>
      ) : (
        'None reported'
      ),
    ],
    ['Agent', `Version ${d.agent_version}`],
  ]
  return (
    <Section title="Details">
      <dl className="panel grid gap-x-6 gap-y-2 p-5 sm:grid-cols-[10rem_1fr]">
        {facts.map(([label, value]) => (
          <div key={label} className="contents">
            <dt className="text-muted">{label}</dt>
            <dd className="break-words text-ink">{value}</dd>
          </div>
        ))}
      </dl>
      {d.benchmarks.length > 0 && (
        <details className="mt-6">
          <summary className="w-fit cursor-pointer font-medium text-ink">Settings its agent checked ({met} of {d.benchmarks.length} as they should be)</summary>
          <div ref={scrollable('Table')} className="mt-3 panel relative overflow-x-auto">
            <table className="data-table lg:min-w-[40rem]">
              <thead>
                <tr>
                  {['Setting', 'Should be', 'Found'].map((h) => <th key={h} scope="col">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {[...d.benchmarks].sort((a, b) => Number(a.passed) - Number(b.passed)).map((b) => (
                  <tr key={b.check_id}>
                    <th scope="row" className="font-normal">{b.title} <span className="text-muted">({b.check_id})</span></th>
                    <td data-label="Should be">{b.expected}</td>
                    <td data-label="Found" className={b.passed ? '' : 'text-critical'}>{b.observed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
      {software.length > 0 && (
        <details className="mt-4">
          <summary className="w-fit cursor-pointer font-medium text-ink">Installed software ({formatNumber(software.length)})</summary>
          <div ref={scrollable('Installed software')} className="panel relative mt-3 max-h-[32rem] overflow-auto">
            <table className="data-table lg:min-w-[36rem]">
              <thead>
                <tr>
                  {['Name', 'Version', 'Newer version'].map((h) => <th key={h} scope="col">{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {software.map((s) => (
                  <tr key={`${s.name}-${s.version}-${s.install_source}`}>
                    <th scope="row" className="font-normal">{s.name}{s.end_of_life && <span className="text-critical">, no longer supported{s.support_ended && ` since ${dayText(s.support_ended)}`}{s.replace_with && `. Move to ${s.replace_with}`}</span>}</th>
                    <td data-label="Version">{s.version}</td>
                    <td data-label="Newer version">{s.available_version || ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </Section>
  )
}
