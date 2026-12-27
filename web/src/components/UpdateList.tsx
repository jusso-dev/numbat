import { useMemo, useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { GROUP_NAME, FIX_STATUS } from '../lib/heal'
import { dueText, formatNumber, plural } from '../lib/format'
import type { SoftwareUpdate, UpdateEndpoint } from '../lib/types'
import { button } from './paths/PathDetail'
import { StatusBadge } from './ui'
import { inputStyle, link } from './styles'
import { useFilters, useParam, openAddress } from '../lib/address'
import { rowClick } from '../lib/rowClick'
import { useCapped } from './capped'
import { scrollable } from '../lib/scrollable'

const RISK: Record<string, [string, 'red' | 'amber' | 'slate']> = { extreme: ['Critical', 'red'], high: ['High', 'amber'], medium: ['Medium', 'slate'], low: ['Low', 'slate'] }

const isWindows = (u: SoftwareUpdate) => u.software.startsWith('Windows')

export function instruction(u: SoftwareUpdate): string {
  switch (u.kind) {
    case 'remove':
      return 'Remove it. The vendor no longer supports it.'
    case 'restart':
      return 'Restart the endpoint. The fixed version is installed, and the old one is still running.'
    case 'no_fix':
      return 'No fixed version has been published. Check the vendor’s advice, or remove it.'
    case 'operating_system':
      return isWindows(u) ? `Install Windows updates up to build ${u.update_to}.` : `Update to ${u.update_to} or later.`
    default:
      return u.newer_than ? `Update to a version newer than ${u.newer_than}.` : `Update to ${u.update_to} or later.`
  }
}

const SHOWN = 25

function Endpoints({ endpoints, onOpenPaths }: { endpoints: UpdateEndpoint[]; onOpenPaths?: (host: string) => void }) {
  const [all, setAll] = useState(false)
  return (
    <>
      <div ref={scrollable('Endpoints that need this update')} className="relative overflow-x-auto">
        <table className="data-table lg:min-w-[36rem]">
        <thead>
          <tr>
            <th>Endpoint</th>
            <th>Installed</th>
            <th>Group</th>
            <th className="text-right">CVEs</th>
            <th>Deadline</th>
          </tr>
        </thead>
        <tbody>
          {(all ? endpoints : endpoints.slice(0, SHOWN)).map((e) => (
            <tr key={e.device_id}>
              <td>
                {onOpenPaths ? (
                  <button
                    type="button"
                    onClick={() => onOpenPaths(e.hostname)}
                    title="Show attack paths through this endpoint"
                    className="font-medium text-accent hover:underline"
                  >
                    {e.hostname}
                  </button>
                ) : (
                  <span className="font-medium text-ink">{e.hostname}</span>
                )}
                {e.internet_facing && <span className="ml-2 text-warning">Internet-facing</span>}
              </td>
              <td data-label="Installed">{e.installed || 'Unknown'}</td>
              <td data-label="Group">{GROUP_NAME[e.ring] ?? e.ring}</td>
              <td data-label="CVEs" className="text-right">{formatNumber(e.cves)}</td>
              <td data-label="Deadline" className={e.overdue ? 'font-medium text-critical' : undefined}>
                {e.in_progress ? 'Waiting for the endpoint to confirm the fix' : dueText(e.due_at, e.overdue)}
              </td>
            </tr>
          ))}
        </tbody>
        </table>
      </div>
      {endpoints.length > SHOWN && !all && (
        <button type="button" onClick={() => setAll(true)} className="mt-2 text-sm font-medium text-accent hover:underline">
          Show all {formatNumber(endpoints.length)} endpoints
        </button>
      )}
    </>
  )
}

const START = { search: '', attacked: false }

/** The estate's vulnerabilities as a to-do list: one row for each update to install, most urgent first. */
export function UpdateList({
  updates,
  endpoints,
  canPlan,
  onPlan,
  onOpenPaths,
}: {
  updates: SoftwareUpdate[]
  /** How many endpoints there are, once that is known. */
  endpoints?: number
  canPlan: boolean
  onPlan: (update: SoftwareUpdate) => void
  onOpenPaths?: (query: string) => void
}) {
  const [open, setOpen] = useParam('update', '')
  const [{ search, attacked }, set] = useFilters(START)

  const shown = useMemo(() => {
    const q = search.trim().toLowerCase()
    return updates.filter(
      (u) =>
        (!attacked || u.exploited.length > 0) &&
        (!q ||
          u.software.toLowerCase().includes(q) ||
          u.exploited.some((c) => c.toLowerCase().includes(q)) ||
          u.endpoints.some((e) => e.hostname.toLowerCase().includes(q))),
    )
  }, [updates, search, attacked])

  const [listed, more] = useCapped(shown, 10, shown.findIndex((u) => u.key === open) + 1)

  if (updates.length === 0) {
    return (
      <p className="py-8 text-center text-sm text-muted">
        {endpoints === 0
          ? 'No endpoint has enrolled yet, so nothing has been checked. Start under Deploy agents.'
          : 'Nothing to update. No known vulnerabilities were found in the software Numbat checks.'}
      </p>
    )
  }

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-end gap-4 text-sm">
        <label className="font-medium text-ink-2">
          Search
          <input
            type="search"
            value={search}
            onChange={(e) => set({ search: e.target.value })}
            placeholder="Software, endpoint or CVE"
            className={`mt-1 block w-64 ${inputStyle}`}
          />
        </label>
        <label className="flex items-center gap-2 pb-1.5 text-ink-2">
          <input type="checkbox" checked={attacked} onChange={(e) => set({ attacked: e.target.checked })} />
          Used in attacks
        </label>
      </div>

      {shown.length === 0 && <p className="py-8 text-center text-sm text-muted">Nothing matches.</p>}

      <ul className="panel-list">
        {listed.map((u) => {
          const expanded = open === u.key
          const automatic = u.kind === 'remove' || (u.kind === 'application' && Boolean(u.winget_id))
          return (
            <li key={u.key} data-testid="update">
              <div onClick={rowClick(() => setOpen(expanded ? '' : u.key))} className="flex cursor-pointer flex-wrap items-center gap-x-4 gap-y-2 py-3 sm:gap-x-6">
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => setOpen(expanded ? '' : u.key)}
                  className="flex min-w-64 flex-1 items-start gap-2 text-left"
                >
                  <ChevronRight
                    aria-hidden
                    className={`mt-0.5 h-4 w-4 shrink-0 text-muted transition-transform ${expanded ? 'rotate-90' : ''}`}
                  />
                  <span>
                    <span className="block text-sm font-semibold text-ink">{u.software}</span>
                    <span className="mt-0.5 block text-sm text-muted">{instruction(u)}</span>
                  </span>
                </button>

                <div className="sm:w-24">
                  <StatusBadge tone={RISK[u.risk_tier]?.[1] ?? 'slate'}>{RISK[u.risk_tier]?.[0] ?? u.risk_tier}</StatusBadge>
                </div>
                <div className="text-sm text-ink-2 sm:w-44">
                  <div>{plural(u.cves, 'CVE')}</div>
                  {u.exploited.length > 0 && (
                    <div className="font-medium text-critical">{formatNumber(u.exploited.length)} used in attacks</div>
                  )}
                </div>
                <div className="text-sm text-ink-2 sm:w-40">
                  <div>{plural(u.endpoints.length, 'endpoint')}</div>
                  <div className={u.overdue > 0 ? 'font-medium text-critical' : 'text-muted'}>
                    {u.overdue > 0 ? `${formatNumber(u.overdue)} overdue` : dueText(u.due_at, false)}
                  </div>
                </div>
                <div className="w-full text-sm empty:hidden sm:w-44 sm:text-right sm:empty:block">
                  {u.fix_status && (
                    <button type="button" onClick={() => openAddress('/auto-heal')} className={link}>{FIX_STATUS[u.fix_status]}</button>
                  )}
                  {automatic && canPlan && !u.fix_status && (
                    <button
                      type="button"
                      onClick={() => onPlan(u)}
                      className={`whitespace-nowrap ${button}`}
                    >
                      Fix with Auto-Heal
                    </button>
                  )}
                </div>
              </div>

              {expanded && (
                <div className="mb-4 text-sm text-ink-2 sm:ml-6">
                  <p>
                    Most urgent: <span className="font-mono font-medium">{u.worst_cve}</span>
                    {u.worst_cve_title && `, ${u.worst_cve_title}`}
                  </p>
                  {u.exploited.length > 0 && (
                    <p className="mt-1">
                      Used in attacks: <span className="font-mono">{u.exploited.slice(0, 12).join(', ')}</span>
                      {u.exploited.length > 12 && ` and ${u.exploited.length - 12} more`}
                    </p>
                  )}
                  {u.kind === 'operating_system' && (
                    <p className="mt-1">
                      Use {isWindows(u) ? 'Windows Update for Business, Intune' : 'your device management'} or your usual
                      update tool. Auto-Heal does not install operating system updates.
                    </p>
                  )}
                  <div className="mt-3">
                    <Endpoints endpoints={u.endpoints} onOpenPaths={onOpenPaths} />
                  </div>
                </div>
              )}
            </li>
          )
        })}
      </ul>
      {more}
    </div>
  )
}
