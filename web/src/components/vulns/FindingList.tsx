import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, saveFile } from '../../lib/api'
import { dueText, formatNumber, plural } from '../../lib/format'
import type { FixRequest } from '../../lib/heal'
import type { CVEAdvisory, VulnFinding } from '../../lib/types'
import { button, field, reason } from '../paths/PathDetail'
import { StatusBadge } from '../ui'
import { useFilters, useParam } from '../../lib/address'
import { rowClick } from '../../lib/rowClick'
import { OpenButton } from '../OpenButton'
import { DownloadMenu } from '../DownloadMenu'
import { scrollable } from '../../lib/scrollable'

const PAGE = 25
const MOST = 1000
const RISK: Record<string, [string, 'red' | 'amber' | 'slate']> = { extreme: ['Critical', 'red'], high: ['High', 'amber'], medium: ['Medium', 'slate'], low: ['Low', 'slate'] }

type Filter = { search: string; status: string; risk: string; attacked: boolean; onPath: boolean }
const START: Filter = { search: '', status: 'unresolved', risk: '', attacked: false, onPath: false }

function queryFor(f: Filter) {
  const q = new URLSearchParams()
  if (f.search.trim()) q.set('q', f.search.trim())
  if (f.status) q.set('status', f.status)
  if (f.risk) q.set('risk_tier', f.risk)
  if (f.attacked) q.set('kev_only', 'true')
  if (f.onPath) q.set('on_attack_path', 'true')
  return q
}

/** Every vulnerability on every endpoint, highest risk first. */
export function FindingList({
  paths,
  canPlan,
  canAccept,
  onPlanFix,
  onOpenPaths,
  onAccept,
}: {
  /** How many attack paths use each CVE. */
  paths: Record<string, number>
  canPlan: boolean
  canAccept: boolean
  onPlanFix: (fix: FixRequest) => void
  onOpenPaths?: (query: string) => void
  onAccept: (f: VulnFinding) => void
}) {
  const [filter, setFilter] = useFilters(START)
  const [typed, setTyped] = useState(filter.search)
  const [limit, setLimit] = useState(PAGE)
  const [data, setData] = useState<{ findings: VulnFinding[]; total: number } | null>(null)
  const [problem, setProblem] = useState('')
  const query = useMemo(() => queryFor(filter), [filter])
  const set = (part: Partial<Filter>) => {
    setFilter(part)
    setLimit(PAGE)
  }

  useEffect(() => {
    let current = true
    const q = new URLSearchParams(query)
    q.set('limit', String(limit))
    api.vulns(q).then(
      (page) => {
        if (!current) return
        setData(page)
        setProblem('')
      },
      (e: unknown) => current && setProblem(reason(e)),
    )
    return () => {
      current = false
    }
  }, [query, limit])
  useEffect(() => {
    if (typed === filter.search) return
    const wait = setTimeout(() => setFilter({ search: typed }), 300)
    return () => clearTimeout(wait)
  }, [typed, filter.search, setFilter])

  const download = useCallback(async (format: string) => {
    const q = new URLSearchParams(query)
    q.set('format', format)
    try {
      saveFile(await api.exportVulns(q))
      setProblem('')
    } catch (e) {
      setProblem(reason(e))
    }
  }, [query])

  const label = 'font-medium text-ink-2'
  const input = `${field} font-normal`
  return (
    <div className="text-sm">
      <div className="flex flex-wrap items-end gap-3">
        <label className={label}>
          Search
          <input type="search" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="CVE, software or endpoint" className={`${input} min-w-64`} />
        </label>
        <label className={label}>
          Show
          <select value={filter.status} onChange={(e) => set({ status: e.target.value })} className={input}>
            <option value="unresolved">Open</option>
            <option value="accepted_risk">Accepted risks</option>
            <option value="resolved">Fixed</option>
            <option value="">Everything</option>
          </select>
        </label>
        <label className={label}>
          Risk
          <select value={filter.risk} onChange={(e) => set({ risk: e.target.value })} className={input}>
            <option value="">Any</option>
            {Object.entries(RISK).map(([id, [name]]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <div className="space-y-1.5 pb-1 text-ink-2">
          <label className="flex items-center gap-2"><input type="checkbox" checked={filter.attacked} onChange={(e) => set({ attacked: e.target.checked })} />Used in attacks</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={filter.onPath} onChange={(e) => set({ onPath: e.target.checked })} />Part of an attack path</label>
        </div>
      </div>

      {problem && <p role="alert" className="mt-4 text-critical">{problem}</p>}
      {data && (
        <>
          <div className="mt-6 flex flex-wrap items-end justify-between gap-4">
            <p className="text-ink-2">
              {plural(data.total, 'vulnerability', 'vulnerabilities')}{data.total > data.findings.length && `, showing the ${formatNumber(data.findings.length)} with the highest risk`}
            </p>
            {data.total > 0 && (
              <DownloadMenu
                choices={[
                  { label: 'Spreadsheet (CSV)', go: () => void download('csv') },
                  { label: 'For other security tools (SARIF)', go: () => void download('sarif') },
                ]}
              />
            )}
          </div>
          {data.findings.length === 0 ? (
            <p className="py-8 text-ink-2">Nothing matches.</p>
          ) : (
            <div ref={scrollable('Vulnerabilities')} className="mt-4 panel relative overflow-x-auto">
              <table className="data-table lg:min-w-[58rem]">
                <thead>
                  <tr>
                    {['Vulnerability', 'Endpoint', 'Software', 'Risk', 'Due'].map((h) => <th key={h} scope="col">{h}</th>)}
                  </tr>
                </thead>
                <tbody className="text-ink-2">
                  {data.findings.map((f) => (
                    <Row key={f.id} f={f} paths={paths[f.cve_id.toUpperCase()] ?? 0} canPlan={canPlan} canAccept={canAccept} onPlanFix={onPlanFix} onOpenPaths={onOpenPaths} onAccept={onAccept} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {data.total > data.findings.length && data.findings.length > 0 && (
            limit < MOST ? (
              <button type="button" onClick={() => setLimit((n) => n + PAGE)} className={`mt-4 ${button}`}>Show more</button>
            ) : (
              <p className="mt-4 text-ink-2">Narrow the search to see others, or download them all.</p>
            )
          )}
        </>
      )}
    </div>
  )
}

/** What an attacker needs before they can use a flaw, from its CVSS vector. */
function needs(vector = ''): string {
  const m = Object.fromEntries(vector.split('/').map((p) => p.split(':')))
  if (m.AV === 'L' || m.AV === 'P') return 'An attacker has to be on the endpoint already.'
  if (m.PR && m.PR !== 'N') return 'An attacker has to be signed in first.'
  if (m.UI && m.UI !== 'N') return 'Someone has to open or visit something first.'
  if (m.AV === 'A') return 'An attacker has to be on the same local network.'
  return m.AV === 'N' && m.UI === 'N' ? 'It can be used over the network, without signing in.' : ''
}

/** Says why a finding has the risk it has, in the order that matters. */
function why(f: VulnFinding): string[] {
  const said: string[] = []
  if (f.in_kev) said.push('Attackers are using it. It is on the list that CISA keeps.')
  if (f.artex_exploited) said.push('It is used in automated attacks.')
  if (f.internet_exposed) said.push('This endpoint can be reached from the internet.')
  if (needs(f.cvss_vector)) said.push(needs(f.cvss_vector))
  if (f.fixed_version === 'UNINSTALL_EOL') said.push('The vendor no longer fixes this software.')
  if (f.cvss_score > 0) said.push(`Its severity is ${f.cvss_score.toFixed(1)} out of 10 (CVSS).`)
  else said.push('Nobody has published its severity yet.')
  if (f.epss_score > 0) said.push(`The chance of an attack somewhere in the next 30 days is ${f.epss_score < 0.01 ? 'under 1' : Math.round(f.epss_score * 100)}% (EPSS).`)
  return said
}

function Row({
  f,
  paths,
  canPlan,
  canAccept,
  onPlanFix,
  onOpenPaths,
  onAccept,
}: {
  f: VulnFinding
  paths: number
  canPlan: boolean
  canAccept: boolean
  onPlanFix: (fix: FixRequest) => void
  onOpenPaths?: (query: string) => void
  onAccept: (f: VulnFinding) => void
}) {
  const [opened, setOpened] = useParam('open', '')
  const open = opened === f.id
  const [advisory, setAdvisory] = useState<CVEAdvisory | null>(null)
  const toggle = () => setOpened(open ? '' : f.id)
  // The full dataset holds thousands of these, so each is read when someone asks.
  useEffect(() => {
    if (open) api.advisory(f.cve_id).then((a) => a && setAdvisory(a), () => undefined)
  }, [open, f.cve_id])
  const [riskName, tone] = RISK[f.risk_tier] ?? [f.risk_tier, 'slate']
  const remove = f.fixed_version === 'UNINSTALL_EOL'
  const present = f.status === 'open' || f.status === 'in_remediation'
  const attacked = f.in_kev || f.artex_exploited
  const due =
    f.status === 'resolved' ? 'Fixed' : f.status === 'accepted_risk' ? 'Risk accepted' : f.status === 'in_remediation' ? 'Fixed, waiting for the endpoint to confirm' : dueText(f.sla_due_at, f.sla_status === 'overdue')
  return (
    <>
      <tr data-testid="finding" onClick={rowClick(toggle)} className="cursor-pointer">
        <th scope="row" className="max-w-sm font-normal">
          <OpenButton open={open} onClick={toggle} label={`${open ? 'Hide' : 'Show'} details of ${f.cve_id} on ${f.hostname}`}>{f.cve_id}</OpenButton>
          <div className="pl-6">
          {f.title && <p className="break-words text-ink-2">{f.title}</p>}
          {attacked && <p className="text-critical">Used in attacks</p>}
          {paths > 0 && onOpenPaths && (
            <button type="button" onClick={() => onOpenPaths(f.cve_id)} className="font-medium text-accent hover:underline">Part of {plural(paths, 'attack path')}</button>
          )}
          </div>
        </th>
        <td>
          {f.hostname}
          {f.internet_exposed && <p className="text-warning">Reachable from the internet</p>}
        </td>
        <td className="max-w-56 break-words">
          {f.software_name}
          <p className="text-muted">{f.installed_version || 'Unknown version'}</p>
        </td>
        <td><StatusBadge tone={tone}>{riskName}</StatusBadge></td>
        <td className={f.sla_status === 'overdue' && present ? 'text-critical' : ''}>{due}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={5} className="bg-paper lg:pl-10!">
            <div className="space-y-4">
              {advisory?.description && <p>{advisory.description}</p>}
              <div>
                <p className="font-medium text-ink">What to do</p>
                <p>{f.remediation_hint}</p>
                {(f.also_fixed ?? 0) > 0 && <p>The same update fixes {plural(f.also_fixed ?? 0, 'less urgent vulnerability', 'less urgent vulnerabilities')}.</p>}
              </div>
              <div>
                <p className="font-medium text-ink">Why its risk is {riskName.toLowerCase()}</p>
                <ul className="list-disc pl-5">{why(f).map((w) => <li key={w}>{w}</li>)}</ul>
              </div>
              {present && (
                <p className="text-muted">
                  Numbat allows {f.sla_window_hours <= 48 ? '48 hours, because attackers are using it or its risk is critical' : '14 days'}. This is Numbat&apos;s own deadline. Compliance checks the Essential Eight timeframes separately.
                </p>
              )}
              {present && (
                <div className="flex flex-wrap gap-2">
                  {canPlan && (f.winget_id || remove) && (
                    <button
                      type="button"
                      onClick={() =>
                        onPlanFix({
                          action_type: remove ? 'app_uninstall' : 'winget_upgrade',
                          package_id: f.winget_id,
                          package_name: f.software_name,
                          target_version: remove || f.newer_than ? undefined : f.update_to || f.fixed_version,
                          cve_id: f.cve_id,
                          device: { id: f.device_id, hostname: f.hostname },
                        })
                      }
                      className={button}
                    >
                      Fix with Auto-Heal
                    </button>
                  )}
                  {canAccept && <button type="button" onClick={() => onAccept(f)} className={button}>Accept the risk</button>}
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  )
}
