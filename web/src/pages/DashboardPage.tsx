import { CircleAlert, CircleCheck, TriangleAlert } from 'lucide-react'
import { StatTile, type TrendPoint } from '../components/StatTile'
import { link as linkStyle } from '../components/styles'
import { SectionCard } from '../components/ui'
import { formatNumber, plural } from '../lib/format'
import type { DashboardPayload, HealthCounter, OverviewUpdate, PostureSnapshot } from '../lib/types'

/** Each measure, and what it counts. */
const COVERAGE: Record<string, [string, string]> = {
  device_vulnerabilities: ['No urgent vulnerabilities', 'endpoint'],
  antivirus_status: ['Antivirus on and up to date', 'endpoint'],
  os_updates: ['Operating system up to date', 'endpoint'],
  device_encryption: ['Disk encrypted', 'endpoint'],
  benchmarks_config: ['Security settings in place', 'setting'],
  software_patching: ['Applications up to date', 'application'],
}

function trendOf(points: PostureSnapshot[] | undefined, read: (p: PostureSnapshot) => number): TrendPoint[] {
  return (points ?? []).map((p) => ({
    label:
      p.label === 'Now' ? 'Now' : new Date(p.recorded_at).toLocaleDateString('en-AU', { day: 'numeric', month: 'short' }),
    value: read(p),
    at: Date.parse(p.recorded_at),
  }))
}

const link = `text-sm ${linkStyle}`

function updateNote(u: OverviewUpdate): string {
  if (u.kind === 'remove') return 'Remove it. The vendor no longer supports it'
  if (u.kind === 'restart') return 'Restart the endpoint. The fixed version is already installed'
  if (u.kind === 'no_fix') return 'No fixed version has been published'
  return u.newer_than ? `Update to a version newer than ${u.newer_than}` : `Update to ${u.update_to} or later`
}

function Coverage({ counters }: { counters: HealthCounter[] }) {
  const known = counters.filter((c) => c.total > 0)
  if (known.length === 0) return <p className="text-sm text-ink-2">No endpoint has reported yet.</p>
  return (
    <ul className="space-y-4 text-sm">
      {known.map((c) => {
        const [label, unit] = COVERAGE[c.key] ?? [c.label, 'check']
        return (
          <li key={c.key} className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-4 gap-y-1.5">
            <span className="text-ink-2">{label}</span>
            <span
              role="meter"
              aria-label={label}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={c.score_pct}
              className="order-last col-span-2 h-1.5 overflow-hidden rounded-sm bg-paper-3"
            >
              <span className="block h-full bg-accent" style={{ width: `${c.score_pct}%` }} />
            </span>
            <span className="text-right tabular-nums text-ink-2">
              {formatNumber(c.passing)} of {plural(c.total, unit)}
            </span>
          </li>
        )
      })}
    </ul>
  )
}

/** What needs doing, whether things are improving, and how well endpoints are protected. */
export function DashboardPage({
  data,
  onNavigate,
  onOpenUpdate,
  onInspectAttackPaths,
}: {
  data: DashboardPayload
  onNavigate: (page: string, params?: Record<string, string>) => void
  onOpenUpdate: (update: OverviewUpdate) => void
  onInspectAttackPaths?: (query?: string) => void
}) {
  const health = data.estate_health
  const level = data.essential_eight_overall_ml
  const reporting = health.total_devices - data.endpoints_silent
  // Nothing found means nothing while there is nothing to look at.
  const nobody = health.total_devices === 0
  const unknown = { value: 'Not known', note: 'No endpoint has enrolled yet' }
  const best = data.best_fixes
  const go = (page: string, query?: string) => {
    if (!query) onNavigate(page)
    else if (page === 'attack-paths' && onInspectAttackPaths) onInspectAttackPaths(query)
    else onNavigate(page, Object.fromEntries(new URLSearchParams(query)))
  }

  return (
    <div className="space-y-6">
      <div className="panel grid divide-y divide-rule sm:grid-cols-2 sm:divide-y-0 xl:grid-cols-4 xl:divide-x">
        <StatTile
          label="Vulnerabilities"
          value={formatNumber(health.open_findings)}
          {...(nobody && unknown)}
          trend={trendOf(data.posture_trends, (p) => p.open_findings)}
          onOpen={() => onNavigate('vulnerabilities')}
        />
        <StatTile
          label="Used in attacks"
          value={formatNumber(health.kev_findings)}
          {...(nobody && unknown)}
          trend={trendOf(data.posture_trends, (p) => p.kev_findings)}
          onOpen={() => onNavigate('vulnerabilities')}
        />
        <StatTile
          label="Endpoints reporting"
          value={nobody ? 'None yet' : `${formatNumber(reporting)} of ${formatNumber(health.total_devices)}`}
          onOpen={() => onNavigate('devices')}
        />
        <StatTile
          label="Essential Eight"
          value={/^ML\d$/.test(level) ? `Level ${level.slice(2)}` : 'Not confirmed'}
          note={data.essential_eight_result}
          onOpen={() => onNavigate('compliance')}
        />
      </div>

      <div className="grid items-start gap-6 xl:grid-cols-5">
        <SectionCard title="Needs attention" flush className="xl:col-span-3">
          {data.attention.length === 0 ? (
            <p className="flex items-center gap-2 px-5 py-4 text-sm text-ink-2">
              <CircleCheck aria-hidden className="h-5 w-5 text-good" />
              Nothing right now.
            </p>
          ) : (
            <ul className="divide-y divide-rule">
              {data.attention.map((item) => (
                <li key={item.title} className="grid grid-cols-[1.25rem_1fr] items-start gap-x-4 gap-y-2 px-5 py-3.5 sm:grid-cols-[1.25rem_1fr_auto]">
                  {item.level === 'critical' ? (
                    <CircleAlert aria-label="Critical" className="mt-0.5 h-5 w-5 shrink-0 text-critical" />
                  ) : (
                    <TriangleAlert aria-label="Warning" className="mt-0.5 h-5 w-5 shrink-0 text-warning-mark" />
                  )}
                  <div className="min-w-0">
                    <p className="text-sm font-medium leading-6 text-ink">{item.title}</p>
                    {item.detail && <p className="text-sm text-ink-2">{item.detail}</p>}
                  </div>
                  <button type="button" onClick={() => go(item.page, item.query)} className={`${link} col-start-2 justify-self-start leading-6 sm:col-start-3`}>
                    {item.action}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </SectionCard>

        <SectionCard
          title="Protection"
          className="xl:col-span-2"
          action={
            <button type="button" onClick={() => onNavigate('devices')} className={link}>
              See endpoints
            </button>
          }
        >
          <Coverage counters={health.counters} />
        </SectionCard>
      </div>

      <div className="grid items-start gap-6 xl:grid-cols-5">
        <SectionCard
          flush
          className="xl:col-span-3"
          title="Install first"
          action={
            data.updates_total > data.updates.length && (
              <button type="button" onClick={() => onNavigate('vulnerabilities')} className={link}>
                All {formatNumber(data.updates_total)} updates
              </button>
            )
          }
        >
          {data.updates.length === 0 ? (
            <p className="px-5 py-4 text-sm text-ink-2">{nobody ? 'No endpoint has reported yet.' : 'Everything Numbat checks is up to date.'}</p>
          ) : (
            <ol className="divide-y divide-rule text-sm">
              {data.updates.map((u) => (
                <li key={u.key} className="flex items-start justify-between gap-4 px-5 py-3">
                  <div className="min-w-0">
                    <button type="button" onClick={() => onOpenUpdate(u)} className="text-left font-medium text-ink hover:underline">
                      {u.software}
                    </button>
                    <p className="text-ink-2">{updateNote(u)}</p>
                  </div>
                  <div className="shrink-0 text-right">
                    <p className="text-ink-2">{plural(u.endpoints, 'endpoint')}</p>
                    {u.overdue > 0 && <p className="font-medium text-critical">{formatNumber(u.overdue)} overdue</p>}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </SectionCard>

        <SectionCard
          flush
          className="xl:col-span-2"
          title="Fixes that break the most attack paths"
          action={
            data.attack_path_summary && data.attack_path_summary.total_paths > 0 && (
              <button type="button" onClick={() => onNavigate('attack-paths')} className={link}>
                All {plural(data.attack_path_summary.total_paths, 'path')}
              </button>
            )
          }
        >
          {best && best.critical_after < best.critical_before && (
            <p className="border-b border-rule px-5 py-3 text-sm font-medium text-ink">
              {best.fixes === 1 ? 'The best fix' : `The best ${best.fixes} fixes together`} would take critical paths from {best.critical_before} to {best.critical_after}.
            </p>
          )}
          {(data.top_choke_points ?? []).length === 0 ? (
            <p className="px-5 py-4 text-sm text-ink-2">{data.attack_path_summary?.looked_at?.length ? 'No attack paths were found.' : 'There is nothing to look at yet.'}</p>
          ) : (
            <ol className="divide-y divide-rule text-sm">
              {(data.top_choke_points ?? []).map((c) => (
                <li key={c.id} className="flex items-start justify-between gap-4 px-5 py-3">
                  <button
                    type="button"
                    onClick={() => go('attack-paths', c.affected_path_ids[0])}
                    className="min-w-0 text-left font-medium text-ink hover:underline"
                  >
                    {c.title}
                  </button>
                  <span className="shrink-0 text-ink-2">{plural(c.paths_broken, 'path')}</span>
                </li>
              ))}
            </ol>
          )}
        </SectionCard>
      </div>
    </div>
  )
}
