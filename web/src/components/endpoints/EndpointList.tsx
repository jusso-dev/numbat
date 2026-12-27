import { useMemo, useState } from 'react'
import { api } from '../../lib/api'
import { ago, formatNumber, plural, systemName } from '../../lib/format'
import { GROUPS, GROUP_NAME, endpoints as endpointCount } from '../../lib/heal'
import type { Endpoint, HostExposureSummary } from '../../lib/types'
import { button, field, primary, reason } from '../paths/PathDetail'
import { useParam } from '../../lib/address'
import { rowClick } from '../../lib/rowClick'
import { scrollable } from '../../lib/scrollable'

const SHOWN = 25
const DAY = 24 * 60 * 60 * 1000
const SYSTEMS: Record<string, string> = { windows: 'Windows', darwin: 'macOS', linux: 'Linux' }

export const acceptsFixes = (d: Endpoint) => d.auto_heal_opt_in && d.auto_heal_permitted
export const IMPORTANT = 'crown-jewel:'
/** Turns the tag "crown-jewel:board-papers" into "board papers". */
export const importantFor = (tags: string[] | undefined) =>
  (tags ?? []).filter((t) => t.startsWith(IMPORTANT)).map((t) => t.slice(IMPORTANT.length).replace(/-/g, ' '))

/** The domains of ASD Essentials that an endpoint can be in. */
export const DOMAINS = [
  ['boundary-services', 'Boundary services'],
  ['identity-services', 'Identity services'],
  ['critical-processes-and-services', 'Critical processes and services'],
  ['privileged-environments', 'Privileged environments'],
  ['business-systems', 'Business systems'],
  ['user-devices', 'User devices'],
] as const

export type Paths = Record<string, HostExposureSummary>
const pathsOf = (d: Endpoint, paths: Paths) => paths[d.hostname.toUpperCase()]

const SHOW: Array<[string, string, (d: Endpoint, paths: Paths) => boolean]> = [
  ['all', 'Every endpoint', () => true],
  ['serious', 'With a serious problem', (d) => d.problems.some((p) => p.serious)],
  ['paths', 'On an attack path', (d, paths) => Boolean(pathsOf(d, paths))],
  ['important', 'Holding something important', (d) => importantFor(d.tags).length > 0],
  ['internet', 'Reachable from the internet', (d) => d.internet_facing],
  ['quiet', 'Quiet for more than a day', (d) => Date.now() - Date.parse(d.last_seen_at) > DAY],
  ['readonly', 'Read-only', (d) => !acceptsFixes(d)],
  ['unchecked', 'Not fully checked for vulnerabilities', (d) => Boolean(d.unchecked)],
  ['nodomain', 'In no domain of ASD Essentials', (d) => (d.domains ?? []).length === 0 && !d.domains_chosen],
]

/** Worst first: what attackers could use now, then how much is wrong. */
const worry = (d: Endpoint, paths: Paths) =>
  (pathsOf(d, paths)?.critical_paths ?? 0) * 1000 + d.problems.filter((p) => p.serious).length * 100 + d.critical_vuln_count * 10 + d.open_vuln_count + d.problems.length

export function EndpointList({
  devices,
  paths,
  canWrite,
  onOpen,
  onOpenPaths,
  onChanged,
}: {
  devices: Endpoint[]
  paths: Paths
  canWrite: boolean
  onOpen: (id: string) => void
  onOpenPaths?: (host: string) => void
  onChanged: (message: string) => Promise<void>
}) {
  const [search, setSearch] = useParam('search', '')
  const [show, setShow] = useParam('show', 'all')
  const [system, setSystem] = useParam('system', 'all')
  const [chosen, setChosen] = useState<string[]>([])
  const [limit, setLimit] = useState(SHOWN)

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase()
    const test = SHOW.find(([id]) => id === show)?.[2] ?? (() => true)
    return devices
      .filter(
        (d) =>
          test(d, paths) &&
          (system === 'all' || d.os === system) &&
          (!q || [d.hostname, d.ip_address, d.os_name, d.os_version, ...(d.tags ?? []), ...importantFor(d.tags)].some((t) => t.toLowerCase().includes(q))),
      )
      .sort((a, b) => worry(b, paths) - worry(a, paths) || a.hostname.localeCompare(b.hostname))
  }, [devices, paths, search, show, system])
  const systems = Object.keys(SYSTEMS).filter((s) => devices.some((d) => d.os === s))
  const everyShownChosen = visible.length > 0 && visible.every((d) => chosen.includes(d.id))

  return (
    <div>
      <div className="flex flex-wrap items-end gap-3 text-sm">
        <label className="font-medium text-ink-2">
          Search
          <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Name, address, system or tag" className={`${field} min-w-64 font-normal`} />
        </label>
        <label className="font-medium text-ink-2">
          Show
          <select value={show} onChange={(e) => setShow(e.target.value)} className={`${field} font-normal`}>
            {SHOW.map(([id, label, test]) => (
              <option key={id} value={id}>{label} ({formatNumber(devices.filter((d) => test(d, paths)).length)})</option>
            ))}
          </select>
        </label>
        {systems.length > 1 && (
          <label className="font-medium text-ink-2">
            System
            <select value={system} onChange={(e) => setSystem(e.target.value)} className={`${field} font-normal`}>
              <option value="all">Any</option>
              {systems.map((s) => <option key={s} value={s}>{SYSTEMS[s]}</option>)}
            </select>
          </label>
        )}
      </div>

      {chosen.length > 0 && <ChangeMany ids={chosen} onDone={async (message) => { setChosen([]); await onChanged(message) }} onCancel={() => setChosen([])} />}

      {visible.length === 0 ? (
        <p className="py-10 text-sm text-ink-2">
          {devices.length === 0 ? 'No endpoint has enrolled yet. Start under Deploy agents.' : 'Nothing matches.'}
        </p>
      ) : (
        <div ref={scrollable('Endpoints')} className="mt-5 panel relative overflow-x-auto">
          <table className="data-table lg:min-w-[56rem]">
            <thead>
              <tr>
                {canWrite && (
                  <th className="w-10 py-3 pl-4">
                    <input
                      type="checkbox"
                      aria-label="Choose every endpoint shown"
                      checked={everyShownChosen}
                      onChange={(e) => setChosen(e.target.checked ? visible.map((d) => d.id) : [])}
                    />
                  </th>
                )}
                {['Endpoint', 'What is wrong', 'Vulnerabilities', 'Attack paths', 'Group', 'Last checked in'].map((h) => (
                  <th key={h} scope="col">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody className="text-ink-2">
              {visible.slice(0, limit).map((d) => (
                <Row
                  key={d.id}
                  d={d}
                  paths={pathsOf(d, paths)}
                  chosen={canWrite ? chosen.includes(d.id) : undefined}
                  onChoose={() => setChosen((c) => (c.includes(d.id) ? c.filter((x) => x !== d.id) : [...c, d.id]))}
                  onOpen={() => onOpen(d.id)}
                  onOpenPaths={onOpenPaths}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {visible.length > limit && (
        <button type="button" onClick={() => setLimit(limit + SHOWN)} className={`mt-4 ${button}`}>
          Show {formatNumber(Math.min(SHOWN, visible.length - limit))} more of {formatNumber(visible.length - limit)}
        </button>
      )}
    </div>
  )
}


function Row({
  d,
  paths,
  chosen,
  onChoose,
  onOpen,
  onOpenPaths,
}: {
  d: Endpoint
  paths?: HostExposureSummary
  chosen?: boolean
  onChoose: () => void
  onOpen: () => void
  onOpenPaths?: (host: string) => void
}) {
  const important = importantFor(d.tags)
  const top = d.problems.slice(0, 3)
  return (
    <tr data-testid="endpoint" onClick={rowClick(onOpen)} className="cursor-pointer">
      {chosen !== undefined && (
        <td>
          <label className="-m-2 inline-flex p-2"><input type="checkbox" aria-label={`Choose ${d.hostname}`} checked={chosen} onChange={onChoose} /></label>
        </td>
      )}
      <th scope="row" className="font-normal">
        <button type="button" onClick={onOpen} className="text-left font-medium text-accent hover:underline">{d.hostname}</button>
        <p className="text-muted">{systemName(d)}</p>
        {d.internet_facing && <p className="text-warning">Reachable from the internet</p>}
        {important.length > 0 && <p className="text-muted">Important: {important.join(', ')}</p>}
      </th>
      <td>
        {top.length === 0 && <span className="text-muted">{d.open_vuln_count > 0 ? 'Only its software' : 'Nothing found'}</span>}
        <ul className="space-y-0.5">
          {top.map((p) => <li key={p.id} className={p.serious ? 'text-critical' : ''}>{p.text}</li>)}
          {d.problems.length > top.length && <li className="text-muted">and {d.problems.length - top.length} more</li>}
        </ul>
      </td>
      <td data-label="Vulnerabilities">
        {d.open_vuln_count === 0 ? <span className="text-muted">{d.unchecked ? 'Not checked' : 'None'}</span> : formatNumber(d.open_vuln_count)}
        {d.critical_vuln_count > 0 && <p className="text-critical">{formatNumber(d.critical_vuln_count)} critical or high</p>}
      </td>
      <td data-label="Attack paths">
        {paths ? (
          <button type="button" aria-label={`${plural(paths.total_paths, 'attack path')} through ${d.hostname}`} onClick={() => onOpenPaths?.(d.hostname)} className="font-medium text-accent hover:underline">
            {formatNumber(paths.total_paths)}
          </button>
        ) : (
          <span className="text-muted">None</span>
        )}
        {paths && paths.critical_paths > 0 && <p className="text-critical">{formatNumber(paths.critical_paths)} critical</p>}
      </td>
      <td data-label="Group">
        {GROUP_NAME[d.rollout_ring]}
        {!acceptsFixes(d) && <p className="text-muted">Read-only</p>}
      </td>
      <td data-label="Checked in" className="whitespace-nowrap">{ago(d.last_seen_at)}</td>
    </tr>
  )
}

/** The most that the server changes in one request. */
const AT_ONCE = 200

function ChangeMany({ ids, onDone, onCancel }: { ids: string[]; onDone: (message: string) => Promise<void>; onCancel: () => void }) {
  const [group, setGroup] = useState('')
  const [fixes, setFixes] = useState('')
  const [tag, setTag] = useState('')
  const [domain, setDomain] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const [what, id] = domain.split(' ')
    let updated = 0
    setBusy(true)
    setProblem('')
    try {
      for (let at = 0; at < ids.length; at += AT_ONCE) {
        const done = await api.bulkUpdateDevices({
          device_ids: ids.slice(at, at + AT_ONCE),
          rollout_ring: group || undefined,
          auto_heal_permitted: fixes ? fixes === 'allow' : undefined,
          add_tag: tag.trim() || undefined,
          add_domain: what === 'add' ? id : undefined,
          remove_domain: what === 'remove' ? id : undefined,
        })
        updated += done.updated
      }
      await onDone(`Changed ${endpointCount(updated)}.`)
    } catch (err) {
      setProblem(updated > 0 ? `${endpointCount(updated)} changed, and then it stopped: ${reason(err)}` : reason(err))
      setBusy(false)
    }
  }
  return (
    <form onSubmit={(e) => void save(e)} aria-label="Change the chosen endpoints" className="mt-5 flex flex-wrap items-end gap-3 panel p-4 text-sm">
      <p className="w-full font-medium text-ink">{endpointCount(ids.length)} chosen</p>
      <label className="text-ink-2">
        Group
        <select value={group} onChange={(e) => setGroup(e.target.value)} className={field}>
          <option value="">Leave as it is</option>
          {GROUPS.map((g) => <option key={g} value={g}>{GROUP_NAME[g]}</option>)}
        </select>
      </label>
      <label className="text-ink-2">
        Auto-Heal
        <select value={fixes} onChange={(e) => setFixes(e.target.value)} className={field}>
          <option value="">Leave as it is</option>
          <option value="allow">Allow fixes</option>
          <option value="stop">Do not allow fixes</option>
        </select>
      </label>
      <label className="text-ink-2">
        Add a tag
        <input value={tag} onChange={(e) => setTag(e.target.value)} className={field} />
      </label>
      <label className="text-ink-2">
        Domain in ASD Essentials
        <select value={domain} onChange={(e) => setDomain(e.target.value)} className={field}>
          <option value="">Leave as it is</option>
          {DOMAINS.map(([id, name]) => <option key={id} value={`add ${id}`}>Add to {name}</option>)}
          {DOMAINS.map(([id, name]) => <option key={id} value={`remove ${id}`}>Take out of {name}</option>)}
        </select>
      </label>
      <button type="submit" disabled={busy || (!group && !fixes && !tag.trim() && !domain)} className={primary}>Save</button>
      <button type="button" onClick={onCancel} className={button}>Cancel</button>
      {problem && <p role="alert" className="w-full text-critical">{problem}</p>}
    </form>
  )
}
