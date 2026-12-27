import { useEffect, useMemo, useRef } from 'react'
import { ChevronRight } from 'lucide-react'
import { plural } from '../../lib/format'
import type { AttackPathAssignment, AttackPathRemediation, DiscoveredAttackPath, Principal } from '../../lib/types'
import { StatusBadge } from '../ui'
import { PathDetail } from './PathDetail'
import { inputStyle } from '../styles'
import { useParam } from '../../lib/address'
import { useCapped } from '../capped'

const SEVERITY = {
  critical: { label: 'Critical', tone: 'red' },
  high: { label: 'High', tone: 'amber' },
  medium: { label: 'Medium', tone: 'slate' },
} as const

const OWNERS = {
  all: 'Anyone',
  mine: 'Me',
  nobody: 'Nobody',
  overdue: 'Someone, and it is overdue',
} as const
type Owner = keyof typeof OWNERS

/** Everything a reader sees about a path. The server searches the same fields. */
const visibleText = (p: DiscoveredAttackPath): string[] => [
  p.id, p.title, p.crown_jewel, p.likelihood, p.business_risk, ...p.affected_hosts, ...p.mitre_techniques, ...p.mitre_tactics, ...p.steps,
  ...p.nodes.flatMap((n) => [n.label, n.sublabel ?? '']), ...p.break_the_chain.flatMap((f) => [f.title, f.cve_id ?? '']),
]

/** Attack paths, most serious first. Opening one shows how it works and what breaks it. */
export function PathList({
  paths,
  total,
  matched,
  search,
  onSearch,
  showFirst,
  open,
  onOpen,
  assignments,
  principal,
  onPlan,
  onChanged,
}: {
  paths: DiscoveredAttackPath[]
  total: number
  matched: number
  search: string
  onSearch: (text: string) => void
  /** The path to scroll to, when the reader came for it. */
  showFirst?: string
  open: string
  onOpen: (id: string) => void
  assignments: AttackPathAssignment[]
  principal: Principal
  onPlan: (fix: AttackPathRemediation) => void
  onChanged: () => Promise<void>
}) {
  const [severity, setSeverity] = useParam<'all' | keyof typeof SEVERITY>('severity', 'all')
  const [owner, setOwner] = useParam<Owner>('responsible', 'all')
  const asked = useRef<HTMLLIElement>(null)
  useEffect(() => {
    asked.current?.scrollIntoView?.({ block: 'start' }) // returns a promise in some browsers, which React would call
  }, [])
  const owners = useMemo(() => new Map(assignments.map((a) => [a.path_id, a])), [assignments])

  const text = search.trim().toLowerCase()
  const shown = paths.filter((p) => {
    const a = owners.get(p.id)
    if (severity !== 'all' && p.severity !== severity) return false
    if (owner === 'mine' && a?.owner_email.toLowerCase() !== principal.email.toLowerCase()) return false
    if (owner === 'nobody' && a) return false
    if (owner === 'overdue' && !a?.overdue) return false
    return !text || visibleText(p).some((s) => s.toLowerCase().includes(text))
  })
  const [listed, more] = useCapped(shown, 10, shown.findIndex((p) => p.id === open) + 1)
  const filtered = text !== '' || severity !== 'all' || owner !== 'all'
  const everything = text ? matched : total

  return (
    <div>
      <div className="flex flex-wrap items-end gap-4 text-sm">
        <div className="text-ink-2">
          <label htmlFor="path-search" className="block font-medium">Search paths</label>
          <input
            id="path-search"
            type="search"
            value={search}
            onChange={(e) => onSearch(e.target.value)}
            placeholder="Endpoint, account or CVE"
            className={`mt-1 w-64 ${inputStyle}`}
          />
        </div>
        <div className="text-ink-2">
          <label htmlFor="path-severity" className="block font-medium">Severity</label>
          <select id="path-severity" value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)} className={`mt-1 ${inputStyle}`}>
            <option value="all">Any</option>
            {(Object.keys(SEVERITY) as Array<keyof typeof SEVERITY>).map((s) => (
              <option key={s} value={s}>{SEVERITY[s].label}</option>
            ))}
          </select>
        </div>
        <div className="text-ink-2">
          <label htmlFor="path-owner" className="block font-medium">Who is responsible</label>
          <select id="path-owner" value={owner} onChange={(e) => setOwner(e.target.value as Owner)} className={`mt-1 ${inputStyle}`}>
            {(Object.keys(OWNERS) as Owner[]).map((o) => (
              <option key={o} value={o}>{OWNERS[o]}</option>
            ))}
          </select>
        </div>
        {filtered && <p className="pb-1.5 text-muted">{plural(shown.length, 'path')}</p>}
      </div>

      {shown.length === 0 ? (
        <p className="panel mt-4 py-8 text-center text-sm text-muted">
          {filtered ? 'Nothing matches.' : 'There are no paths to show.'}
        </p>
      ) : (
        <ul className="panel-list mt-4">
          {listed.map((p) => {
            const expanded = open === p.id
            const a = owners.get(p.id)
            return (
              <li key={p.id} data-testid="path" ref={p.id === showFirst ? asked : undefined} className="scroll-mt-20">
                <button
                  type="button"
                  aria-expanded={expanded}
                  onClick={() => onOpen(expanded ? '' : p.id)}
                  className="grid w-full grid-cols-[1rem_1fr] items-start gap-x-3 gap-y-1 py-3 text-left text-sm sm:grid-cols-[1rem_5rem_1fr_12rem]"
                >
                  <ChevronRight aria-hidden className={`mt-0.5 h-4 w-4 text-muted transition-transform ${expanded ? 'rotate-90' : ''}`} />
                  <span>
                    <StatusBadge tone={SEVERITY[p.severity].tone}>{SEVERITY[p.severity].label}</StatusBadge>
                  </span>
                  <span className="col-start-2 font-medium text-ink sm:col-start-3">{p.title}</span>
                  {a && (
                    <span className={`col-start-2 truncate text-xs sm:col-start-4 sm:text-right ${a.overdue ? 'font-medium text-critical' : 'text-muted'}`}>
                      {a.overdue ? 'Overdue, ' : ''}
                      {a.owner_email}
                    </span>
                  )}
                </button>
                {expanded && (
                  <div className="sm:pl-7">
                    <PathDetail path={p} principal={principal} assignment={a} onPlan={onPlan} onChanged={onChanged} />
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}
      {more}
      {everything > paths.length && (
        <p className="mt-3 text-sm text-muted">
          These are the {plural(paths.length, 'most serious path')} of {plural(everything, 'path')}. Search to find the others.
        </p>
      )}
    </div>
  )
}
