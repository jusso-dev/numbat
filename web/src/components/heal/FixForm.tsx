import { cloneElement, useCallback, useEffect, useId, useRef, useState, type ReactElement, type ReactNode } from 'react'
import { api } from '../../lib/api'
import { formatNumber, plural } from '../../lib/format'
import { GROUPS, capital, endpoints, heldText, whatItDoes, type FixRequest } from '../../lib/heal'
import type { BenchmarkFix, HealJob, HealPreflightReport, MaintenanceWindow, Principal, WingetPackage } from '../../lib/types'
import { button, field, primary, reason } from '../paths/PathDetail'
import { Command, EndpointTable } from './Rollouts'

const ACTIONS: Array<[FixRequest['action_type'], string]> = [
  ['winget_upgrade', 'Update an app'],
  ['benchmark_fix', 'Change a Windows setting'],
  ['app_uninstall', 'Remove an app'],
  ['msi_install', 'Install a package from a web address'],
]
const OTHER = 'other'
const FIRST = 'any'
const NOW = 'now'

function Field({ label, optional, help, children }: { label: string; optional?: boolean; help?: ReactNode; children: ReactElement<{ id?: string; 'aria-describedby'?: string }> }) {
  const id = useId()
  return (
    <div className="text-sm">
      <label htmlFor={id} className="font-medium text-ink-2">
        {label}
        {optional && <span className="font-normal text-muted"> (optional)</span>}
      </label>
      {cloneElement(children, { id, 'aria-describedby': help ? `${id}-help` : undefined })}
      {help && <p id={`${id}-help`} className="mt-1 text-muted">{help}</p>}
    </div>
  )
}

/** Fill in a fix, see exactly what it would change, and only then ask for it. */
export function FixForm({
  start,
  principal,
  packages,
  settings,
  windows,
  onAsked,
  onSaved,
}: {
  start: FixRequest | null
  principal: Principal
  packages: WingetPackage[]
  settings: BenchmarkFix[]
  windows: MaintenanceWindow[]
  onAsked: (job: HealJob) => Promise<void>
  onSaved: (name: string) => Promise<void>
}) {
  const open = windows.filter((w) => w.enabled)
  const known = !start?.package_id || packages.some((p) => p.winget_id === start.package_id)
  const [action, setAction] = useState<FixRequest['action_type']>(start?.action_type ?? 'winget_upgrade')
  const [pick, setPick] = useState(known ? (start?.package_id ?? '') : OTHER)
  const [otherId, setOtherId] = useState(known ? '' : (start?.package_id ?? ''))
  const [name, setName] = useState(start?.package_name ?? '')
  const [version, setVersion] = useState(start?.target_version ?? '')
  const [pin, setPin] = useState(start?.pin_version ?? false)
  const [url, setUrl] = useState(start?.download_url ?? '')
  const [sha, setSha] = useState(start?.expected_sha256 ?? '')
  const [setting, setSetting] = useState(start?.benchmark_fix_id ?? '')
  const [timing, setTiming] = useState(start?.maintenance_window_id || (windows.length > 0 ? FIRST : NOW))
  const [onlyDevice, setOnlyDevice] = useState(Boolean(start?.device))
  const [report, setReport] = useState<HealPreflightReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const chosen = settings.find((s) => s.id === setting)
  const canAsk = principal.permissions.includes('heal:request')

  const fix: FixRequest = { action_type: action }
  if (action === 'winget_upgrade') {
    fix.package_id = pick === OTHER ? otherId.trim() : pick
    fix.package_name = packages.find((p) => p.winget_id === pick)?.name ?? (name.trim() || otherId.trim())
    fix.target_version = version.trim() || undefined
    fix.pin_version = pin && Boolean(version.trim())
    // A CVE from another page still applies while the app is the one it came with.
    if (fix.package_id === start?.package_id) fix.cve_id = start?.cve_id
  } else if (action === 'app_uninstall') {
    fix.package_name = name.trim()
    if (name === start?.package_name) fix.package_id = start?.package_id
  } else if (action === 'msi_install') {
    Object.assign(fix, { package_name: name.trim(), download_url: url.trim(), expected_sha256: sha.trim() })
  } else {
    fix.benchmark_fix_id = setting
  }
  const payload = {
    ...fix,
    target_rings: GROUPS,
    device_ids: onlyDevice && start?.device ? [start.device.id] : undefined,
    respect_maintenance_window: timing !== NOW,
    maintenance_window_id: timing === NOW || timing === FIRST ? undefined : timing,
  }

  const check = async () => {
    setProblem('')
    setBusy(true)
    try {
      setReport((await api.preflightHealJob(payload)).preflight)
    } catch (e) {
      setProblem(reason(e))
    } finally {
      setBusy(false)
    }
  }
  // Another page or a saved fix has already said what to do, so show the result straight away.
  const first = useRef(check)
  useEffect(() => {
    if (start) void first.current()
  }, [start])

  const ask = async (dryRun: boolean) => {
    setProblem('')
    setBusy(true)
    try {
      await onAsked((await api.createHealJob({ ...payload, dry_run: dryRun })).job)
    } catch (e) {
      setProblem(reason(e))
      setBusy(false)
    }
  }
  /** What was checked is no longer what would be asked for. */
  const change = useCallback(<T,>(set: (v: T) => void) => (v: T) => {
    set(v)
    setReport(null)
  }, [])

  return (
    <div className="grid items-start gap-6 lg:grid-cols-[24rem_minmax(0,1fr)]">
      <form
        className="panel space-y-5 p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void check()
        }}
      >
        <Field label="What to do">
          <select value={action} onChange={(e) => change(setAction)(e.target.value as FixRequest['action_type'])} className={field}>
            {ACTIONS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
        </Field>

        {action === 'winget_upgrade' && (
          <>
            <Field label="App">
              <select required value={pick} onChange={(e) => change(setPick)(e.target.value)} className={field}>
                <option value="" disabled>Choose an app</option>
                {packages.map((p) => <option key={p.winget_id} value={p.winget_id}>{p.name}</option>)}
                <option value={OTHER}>Another app</option>
              </select>
            </Field>
            {pick === OTHER && (
              <Field label="Winget ID" help={<>To find it, run <code className="font-mono text-xs">winget search</code> and the name of the app.</>}>
                <input required value={otherId} onChange={(e) => change(setOtherId)(e.target.value)} placeholder="Vendor.App" className={field} />
              </Field>
            )}
            <Field label="Minimum version" optional help="Endpoints that already have it are left alone. The others get the newest version.">
              <input value={version} onChange={(e) => change(setVersion)(e.target.value)} className={field} />
            </Field>
            {version.trim() && (
              <label className="flex items-center gap-2 text-sm text-ink-2">
                <input type="checkbox" checked={pin} onChange={(e) => change(setPin)(e.target.checked)} />
                Install version {version.trim()} even if there is a newer one
              </label>
            )}
          </>
        )}
        {action === 'benchmark_fix' && (
          <Field label="Setting" help={chosen?.description}>
            <select required value={setting} onChange={(e) => change(setSetting)(e.target.value)} className={field}>
              <option value="" disabled>Choose a setting</option>
              {settings.map((s) => <option key={s.id} value={s.id}>{s.title}</option>)}
            </select>
          </Field>
        )}
        {(action === 'app_uninstall' || action === 'msi_install') && (
          <Field label="Name of the app" help={action === 'app_uninstall' ? 'As Windows shows it under Installed apps.' : undefined}>
            <input required value={name} onChange={(e) => change(setName)(e.target.value)} className={field} />
          </Field>
        )}
        {action === 'msi_install' && (
          <>
            <Field label="Address of the installer" help="An MSI file, over HTTPS.">
              <input required type="url" pattern="https://.*" value={url} onChange={(e) => change(setUrl)(e.target.value)} className={field} />
            </Field>
            <Field label="SHA-256 checksum" help="Get this from the vendor. An endpoint refuses to install a file that does not match.">
              <input required pattern="\s*[0-9a-fA-F]{64}\s*" title="64 letters and digits" value={sha} onChange={(e) => change(setSha)(e.target.value)} className={`${field} font-mono`} />
            </Field>
          </>
        )}

        {start?.device && (
          <fieldset className="text-sm text-ink-2">
            <legend className="font-medium">Where</legend>
            <label className="mt-2 flex items-center gap-2">
              <input type="radio" name="where" checked={onlyDevice} onChange={() => change(setOnlyDevice)(true)} />
              Only {start.device.hostname}
            </label>
            <label className="mt-1.5 flex items-center gap-2">
              <input type="radio" name="where" checked={!onlyDevice} onChange={() => change(setOnlyDevice)(false)} />
              Every endpoint that needs it, canary first
            </label>
          </fieldset>
        )}

        <Field label="When" help={open.length === 0 ? 'There is no maintenance window that is turned on.' : undefined}>
          <select value={timing} onChange={(e) => change(setTiming)(e.target.value)} className={field}>
            {windows.length > 0 && <option value={FIRST}>In the next maintenance window</option>}
            {open.map((w) => <option key={w.id} value={w.id}>Only in: {w.name}</option>)}
            <option value={NOW}>{open.length > 0 ? 'As soon as it is approved, if the approver agrees' : 'As soon as it is approved'}</option>
          </select>
        </Field>
        <button type="submit" disabled={busy} className={report ? button : primary}>
          {busy && !report ? 'Checking' : 'Show what this would change'}
        </button>
      </form>

      <div aria-live="polite" className="panel min-w-0 p-5 text-sm">
        {problem && <p role="alert" className="mb-4 text-critical">{problem}</p>}
        {report ? (
          <Report fix={fix} title={chosen?.title} report={report} asap={timing === NOW}>
            <div className="flex flex-wrap items-center gap-2 border-t border-rule pt-5">
              {report.eligible_count > 0 && canAsk && (
                <button type="button" disabled={busy} onClick={() => void ask(false)} className={primary}>Ask for approval</button>
              )}
              {!canAsk && report.matched_endpoints > report.not_applicable_count && (
                <button type="button" disabled={busy} onClick={() => void ask(true)} className={primary}>Save as a plan</button>
              )}
              {principal.permissions.includes('settings:manage') && action !== 'msi_install' && !onlyDevice && (
                <SaveFix fix={fix} windowId={payload.maintenance_window_id} suggested={chosen?.title ?? whatItDoes(fix)} onSaved={onSaved} />
              )}
            </div>
            {report.eligible_count > 0 && (
              <p className="text-ink-2">
                {canAsk
                  ? 'Nothing changes until someone else approves it.'
                  : 'Saving it changes nothing. An operator or admin can then ask for approval.'}
              </p>
            )}
          </Report>
        ) : (
          !problem && !busy && (
            <div className="space-y-3 text-ink-2">
              <p>You will see which endpoints would change, and the exact command, before you ask for anything.</p>
              <p>
                After approval, canary endpoints go first, then pilot, then everyone else. If more than a quarter of a group
                fails, the rest are left alone.
              </p>
            </div>
          )
        )}
      </div>
    </div>
  )
}

function Report({ fix, title, report: r, asap, children }: { fix: FixRequest; title?: string; report: HealPreflightReport; asap: boolean; children: ReactNode }) {
  const groups = GROUPS.filter((g) => r.ring_breakdown[g] > 0).map((g) => `${formatNumber(r.ring_breakdown[g])} ${g === 'broad' ? 'other' : g}`)
  const quiet = r.devices.filter((d) => d.eligible && d.stale_heartbeat).length
  const facts: string[] = []
  if (r.read_only_skipped_count > 0) {
    const one = r.read_only_skipped_count === 1
    facts.push(`${endpoints(r.read_only_skipped_count)} ${one ? 'needs it but is' : 'need it but are'} read-only. To include ${one ? 'it' : 'them'}, allow fixes on the Endpoints page.`)
  }
  if (r.not_applicable_count > 0) facts.push(`${endpoints(r.not_applicable_count)} ${r.not_applicable_count === 1 ? 'does' : 'do'} not need it.`)
  if (quiet > 0) facts.push(`${endpoints(quiet)} ${quiet === 1 ? 'has' : 'have'} been quiet for over a day, and will get it when ${quiet === 1 ? 'it checks' : 'they check'} in, for up to 14 days.`)
  if (r.estimated_cves_closed > 0) facts.push(`It closes ${plural(r.estimated_cves_closed, 'open vulnerability', 'open vulnerabilities')}.`)
  if (r.attack_paths_broken_count > 0) facts.push(`It stops ${plural(r.attack_paths_broken_count, 'attack path')}.`)
  const order = (d: HealPreflightReport['devices'][number]) =>
    (d.eligible ? 0 : d.read_only_skipped ? 10 : 20) + GROUPS.findIndex((g) => g === d.ring)
  return (
    <section aria-label="What this would change" className="space-y-5">
      <div>
        <h3 className="text-base font-semibold text-ink">
          {r.eligible_count > 0 ? `This would change ${endpoints(r.eligible_count)}` : 'This would not change anything'}
        </h3>
        <p className="mt-1 text-ink-2">
          {title ?? whatItDoes(fix)}{groups.length > 0 && `: ${groups.join(', then ')}`}.
        </p>
      </div>
      {facts.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-ink-2">
          {facts.map((f) => <li key={f}>{f}</li>)}
        </ul>
      )}
      {r.eligible_count > 0 && (
        <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-[8rem_1fr]">
          <dt className="font-medium text-ink">When</dt>
          <dd className="text-ink-2">
            {r.held_because
              ? `${heldText(r.held_because, r.opens_at, 'once approved, ')}${asap ? ' The approver will see that you want it sooner, and can let it start straight away.' : ''}`
              : 'As soon as it is approved, when each endpoint next checks in.'}
          </dd>
          <dt className="font-medium text-ink">Command</dt>
          <dd><Command text={r.command_preview} /></dd>
          <dt className="font-medium text-ink">To undo it</dt>
          <dd className="break-words text-ink-2">{r.rollback_guidance}</dd>
        </dl>
      )}
      {r.devices.length > 0 && (
        <details>
          <summary className="w-fit cursor-pointer text-ink-2 hover:text-ink">See {endpoints(r.devices.length)}</summary>
          <EndpointTable
            name="Endpoints that it would change"
            rows={[...r.devices]
              .sort((a, b) => order(a) - order(b))
              .map((d) => ({ id: d.device_id, hostname: d.hostname, group: d.ring, result: d.eligible ? 'Would change' : d.read_only_skipped ? 'Read-only' : 'Not needed', detail: d.eligible ? '' : capital(d.reason) }))}
          />
        </details>
      )}
      {children}
    </section>
  )
}

function SaveFix({ fix, windowId, suggested, onSaved }: { fix: FixRequest; windowId?: string; suggested: string; onSaved: (name: string) => Promise<void> }) {
  const [name, setName] = useState<string | null>(null)
  const [problem, setProblem] = useState('')
  if (name === null) {
    return <button type="button" onClick={() => setName(suggested)} className={button}>Save it to use again</button>
  }
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.saveHealPolicy({
        name,
        description: '',
        action_type: fix.action_type,
        package_id: fix.package_id,
        package_name: fix.package_name,
        target_version: fix.target_version,
        pin_version: fix.pin_version,
        benchmark_fix_id: fix.benchmark_fix_id,
        target_rings: [...GROUPS],
        maintenance_window_id: windowId,
        failure_threshold_pct: 25,
        enabled: true,
      })
      await onSaved(name)
    } catch (err) {
      setProblem(reason(err))
    }
  }
  return (
    <form onSubmit={(e) => void save(e)} className="flex flex-wrap items-end gap-2">
      <label className="font-medium text-ink-2">
        Name
        <input required autoFocus value={name} onChange={(e) => setName(e.target.value)} className={`${field} min-w-64 font-normal`} />
      </label>
      <button type="submit" className={button}>Save</button>
      {problem && <p role="alert" className="w-full text-critical">{problem}</p>}
    </form>
  )
}
