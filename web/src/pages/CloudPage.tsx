import { useEffect, useState, type ReactNode } from 'react'
import { useCapped } from '../components/capped'
import { Loading } from '../components/Loading'
import { PageActions } from '../components/PageActions'
import { button, inputStyle, link } from '../components/styles'
import { StatusBadge } from '../components/ui'
import { api, formatShortDate, saveFile } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import type { CloudFinding, CloudResource, CloudService, Principal } from '../lib/types'

const RANK = { critical: 0, high: 1, medium: 2, low: 3 }
const TONE = { critical: 'red', high: 'amber', medium: 'slate', low: 'slate' } as const
const code = 'font-mono text-xs text-ink'
/** What each service can be checked for, and how to begin. */
const CONNECT: Record<string, ReactNode> = {
  azure: (
    <>
      Numbat can look for open networks, Application Gateway WAF and TLS, backup vault protection, public storage, disks, databases and registries, AI services, messaging and automation gaps, virtual machine security, too many owners and Defender plans that are off. It only reads. Give the app that you use for Microsoft 365 the Reader role in Azure, set{' '}
      <code className={code}>NUMBAT_AZURE=true</code>, and restart the server.
    </>
  ),
  azure_devops: (
    <>
      Numbat can look for public projects, branches without reviews, stale approvals or unresolved comment checks, and pipelines that reach too far. Add the app that you use for Microsoft 365 to your organisation, set{' '}
      <code className={code}>NUMBAT_AZURE_DEVOPS_ORG</code> to its name, and restart the server.
    </>
  ),
  atlassian: (
    <>
      Numbat can find what anybody on the internet can see in Jira and Confluence. It asks without signing in, so it needs no account. Set <code className={code}>NUMBAT_ATLASSIAN_SITE</code> to your
      address, such as <code className={code}>https://agency.atlassian.net</code>, and restart the server.
    </>
  ),
}
const heading = 'text-base font-semibold text-ink'
// Confirmed against internal/attackpath/view.go and cloud_paths.go: IDs start with AP-CLOUD-
// (avoiding the AP- prefix here because App.tsx routes AP-* queries to a single path ID).
const ATTACK_PATH_QUERY: Record<string, string> = {
  azure: 'Azure',
  azure_devops: 'Azure DevOps',
  atlassian: 'Atlassian',
}

function Resources({ list, total, title }: { list: CloudResource[]; total: number; title: string }) {
  const [shown, more] = useCapped(list)
  if (list.length === 0) return null
  return (
    <div>
      <p className="font-medium text-ink">{title}</p>
      <ul aria-label={title} className="mt-1 divide-y divide-rule">
        {shown.map((r) => (
          <li key={r.id + r.name + r.where} className="grid gap-x-6 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
            <span className="break-words font-medium text-ink">{r.name}</span>
            <span className="break-words text-ink-2">{r.where}</span>
            {r.note && <span className="break-words text-ink-2 sm:col-span-2">{r.note}</span>}
          </li>
        ))}
      </ul>
      {more}
      {total > list.length && <p className="mt-2 text-ink-2">These are the first {formatNumber(list.length)} of {formatNumber(total)}.</p>}
    </div>
  )
}

function Row({ f }: { f: CloudFinding }) {
  return (
    <li className="py-1" data-testid="cloud-finding">
      <details>
        <summary className="cursor-pointer py-3">
          <span className="inline-grid w-[calc(100%-1.5rem)] gap-x-4 gap-y-1 align-top sm:grid-cols-[6rem_minmax(0,1fr)]">
            <span>
              <StatusBadge tone={f.status === 'fail' ? TONE[f.severity] : 'slate'}>{f.status === 'fail' ? f.severity[0].toUpperCase() + f.severity.slice(1) : 'Not known'}</StatusBadge>
            </span>
            <span>
              <span className="block font-medium text-ink">{f.status === 'fail' ? f.problem : f.title}</span>
              <span className="block text-ink-2">{f.found}</span>
              {f.area && <span className="mt-0.5 block text-xs text-muted">{f.area}</span>}
            </span>
          </span>
        </summary>
        <div className="space-y-4 pb-4 sm:pl-[8.5rem]">
          <p className="text-ink-2">{f.why}</p>
          <p className="text-ink">
            {f.fix} <a href={f.learn} target="_blank" rel="noreferrer" className={link}>What the vendor says about this</a>
          </p>
          <Resources list={f.wrong} total={f.wrong_total} title="Change these" />
          <Resources list={f.unsure} total={f.unsure_total} title="Look at these yourself" />
        </div>
      </details>
    </li>
  )
}

function Rows({ list }: { list: CloudFinding[] }) {
  return <ul className="panel-list">{list.map((f) => <Row key={f.id} f={f} />)}</ul>
}

function Results({ service }: { service: CloudService }) {
  const snap = service.snapshot!
  const [area, setArea] = useState('')
  const [severity, setSeverity] = useState<'' | CloudFinding['severity']>('')
  const [query, setQuery] = useState('')
  const by = (status: CloudFinding['status']) => snap.findings.filter((f) => f.status === status).sort((a, b) => RANK[a.severity] - RANK[b.severity])
  const [failed, unknown, passed, nothing] = [by('fail'), by('not_assessed'), by('pass'), by('not_applicable')]
  const areaCounts = new Map<string, number>()
  for (const f of snap.findings) {
    if (f.area) areaCounts.set(f.area, (areaCounts.get(f.area) ?? 0) + 1)
  }
  const areas = [...areaCounts.entries()].sort(([a], [b]) => a.localeCompare(b))
  const selectedArea = area && areaCounts.has(area) ? area : ''
  const trimmedQuery = query.trim().toLowerCase()
  const matches = (f: CloudFinding) => {
    if (selectedArea && f.area !== selectedArea) return false
    if (severity && f.severity !== severity) return false
    if (!trimmedQuery) return true
    const haystack = [
      f.id,
      f.title,
      f.problem,
      f.area,
      f.found,
      ...f.wrong.flatMap((r) => [r.name, r.where, r.note]),
      ...f.unsure.flatMap((r) => [r.name, r.where, r.note]),
    ]
    return haystack.some((v) => v?.toLowerCase().includes(trimmedQuery))
  }
  const [visibleFailed, visibleUnknown, visiblePassed, visibleNothing] = [
    failed.filter(matches),
    unknown.filter(matches),
    passed.filter(matches),
    nothing.filter(matches),
  ]
  const totalVisible = visibleFailed.length + visibleUnknown.length + visiblePassed.length + visibleNothing.length
  const hasFilter = Boolean(selectedArea || severity || trimmedQuery)
  const onlyArea = Boolean(selectedArea && !severity && !trimmedQuery)
  const statusText = onlyArea
    ? visibleFailed.length === 0 && visibleUnknown.length === 0
      ? `No checks need attention in ${selectedArea}.`
      : `Showing checks in ${selectedArea}.`
    : totalVisible === 0
      ? 'No checks match the current filters.'
      : visibleFailed.length === 0 && visibleUnknown.length === 0
        ? 'No checks need attention for the current filters.'
        : 'Showing matching checks.'
  const [advice, more] = useCapped(snap.advice)
  const checked = failed.length + passed.length
  return (
    <div className="space-y-8 text-sm">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className={heading}>
            {service.name}: {checked === 0 ? 'nothing could be checked' : failed.length === 0 ? `${checked} of ${checked + unknown.length} checks pass` : `${failed.length} of ${checked + unknown.length} checks need attention`}
            {checked > 0 && unknown.length > 0 && `, and ${unknown.length} ${unknown.length === 1 ? 'is' : 'are'} not known`}
          </h2>
          <p className="mt-0.5 text-ink-2">
            {snap.scope.length > 3 ? `${snap.scope.slice(0, 3).join(', ')} and ${formatNumber(snap.scope.length - 3)} more` : snap.scope.join(', ')}. Read {formatShortDate(snap.synced_at)}.
          </p>
        </div>
        {snap.findings.length > 1 && (
          <div className="flex flex-wrap items-center gap-3">
            {areas.length > 1 && (
              <div className="flex items-center gap-2">
                <label htmlFor={`area-filter-${service.id}`} className="text-sm font-medium text-ink-2">
                  Area
                </label>
                <select
                  id={`area-filter-${service.id}`}
                  value={selectedArea}
                  onChange={(e) => setArea(e.target.value)}
                  className={inputStyle}
                >
                  <option value="">All areas</option>
                  {areas.map(([name, total]) => (
                    <option key={name} value={name}>
                      {name} ({formatNumber(total)})
                    </option>
                  ))}
                </select>
              </div>
            )}
            <div className="flex items-center gap-2">
              <label htmlFor={`severity-filter-${service.id}`} className="text-sm font-medium text-ink-2">
                Severity
              </label>
              <select
                id={`severity-filter-${service.id}`}
                value={severity}
                onChange={(e) => setSeverity(e.target.value as '' | CloudFinding['severity'])}
                className={inputStyle}
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor={`search-filter-${service.id}`} className="text-sm font-medium text-ink-2">
                Filter checks
              </label>
              <input
                id={`search-filter-${service.id}`}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search checks or resources"
                className={inputStyle}
              />
            </div>
          </div>
        )}
      </div>
      {hasFilter && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-ink-2">
          <p>{statusText}</p>
          <button
            type="button"
            onClick={() => {
              setArea('')
              setSeverity('')
              setQuery('')
            }}
            className={link}
          >
            Clear filters
          </button>
        </div>
      )}
      {visibleFailed.length > 0 && <Rows list={visibleFailed} />}
      {visibleUnknown.length > 0 && (
        <section>
          <h3 className={heading}>Not known</h3>
          <p className="mb-3 mt-1 text-ink-2">These do not count as passed.</p>
          <Rows list={visibleUnknown} />
        </section>
      )}
      {snap.unread?.recommendations && <p className="text-ink-2">What Defender for Cloud recommends could not be read: {snap.unread.recommendations}.</p>}
      {snap.advice.length > 0 && (
        <section>
          <h3 className={heading}>What Defender for Cloud recommends</h3>
          <ul className="mt-3 panel-list">
            {advice.map((a) => (
              <li key={a.title + a.severity} className="grid gap-x-4 gap-y-1 py-3 sm:grid-cols-[6rem_minmax(0,1fr)_auto]">
                <StatusBadge tone={TONE[a.severity]}>{a.severity[0].toUpperCase() + a.severity.slice(1)}</StatusBadge>
                <span className="text-ink">{a.title}</span>
                <span className="text-ink-2">{plural(a.resources, 'resource')}</span>
              </li>
            ))}
          </ul>
          {more}
        </section>
      )}
      {(visiblePassed.length > 0 || visibleNothing.length > 0) && (
        <details>
          <summary className="cursor-pointer font-medium text-ink">
            {[visiblePassed.length > 0 && plural(visiblePassed.length, 'check passes', 'checks pass'), visibleNothing.length > 0 && plural(visibleNothing.length, 'has nothing to look at', 'have nothing to look at')].filter(Boolean).join(', and ')}
          </summary>
          <ul className="mt-3 panel-list">
            {[...visiblePassed, ...visibleNothing].map((f) => (
              <li key={f.id} className="py-2.5">
                <p className="text-ink">{f.title}</p>
                <p className="mt-0.5 text-ink-2">{f.found}</p>
                {f.area && <p className="mt-0.5 text-xs text-muted">{f.area}</p>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

/** How the organisation's cloud services are set up, and what lets more people in than it should. */
export function CloudPage({ principal, onInspectAttackPaths }: { principal: Principal; onInspectAttackPaths?: (query?: string) => void }) {
  const [services, setServices] = useState<CloudService[] | null>(null)
  const [reading, setReading] = useState(false)
  const [problem, setProblem] = useState('')
  useEffect(() => {
    api.cloud().then((d) => setServices(d.services)).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The cloud services could not be loaded.'))
  }, [])

  const readAgain = async () => {
    setReading(true)
    setProblem('')
    try {
      setServices((await api.readCloud()).services)
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'The cloud services could not be read.')
      // One of them failed. The others may have been read.
      await api.cloud().then((d) => setServices(d.services)).catch(() => undefined)
    } finally {
      setReading(false)
    }
  }

  const note = problem && <p role="alert" className="mb-6 text-sm text-critical">{problem}</p>
  if (!services) return note || <Loading />
  const connected = services.filter((s) => s.connected)
  const canSync = connected.length > 0 && principal.permissions.includes('m365:sync')
  const failing = connected.filter((s) => s.snapshot?.findings.some((f) => f.status === 'fail'))
  const canSeePaths = Boolean(onInspectAttackPaths) && failing.length > 0
  const attackPathQuery = failing.length === 1 ? (ATTACK_PATH_QUERY[failing[0].id] ?? failing[0].name) : 'cloud'
  return (
    <div>
      {note}
      {(canSeePaths || connected.length > 0 || canSync) && (
        <PageActions>
          {canSeePaths && (
            <button type="button" onClick={() => onInspectAttackPaths?.(attackPathQuery)} className={button}>
              See attack paths
            </button>
          )}
          {connected.length > 0 && (
            <button type="button" onClick={() => { setProblem(''); api.cloudCSV().then(saveFile).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The cloud settings could not be exported.')) }} className={button}>
              Export CSV
            </button>
          )}
          {canSync && (
            <button type="button" disabled={reading} onClick={() => void readAgain()} className={button}>{reading ? 'Reading...' : 'Read again'}</button>
          )}
        </PageActions>
      )}
      <div className="space-y-12">
        {connected.map((s) => (
          <div key={s.id}>
            {s.problem && !problem && <p className="mb-6 text-sm text-critical">The last reading of {s.name} failed: {s.problem}.{s.snapshot && ' You see what was found before that.'}</p>}
            {s.snapshot ? <Results service={s} /> : !s.problem && <p className="text-sm text-ink-2">{s.name} is connected, and has not been read yet.</p>}
          </div>
        ))}
        {services.filter((s) => !s.connected).map((s) => (
          <section key={s.id} className="panel max-w-2xl p-5 text-sm">
            <h2 className={heading}>{s.name} is not connected</h2>
            <p className="mt-2 text-ink-2">{CONNECT[s.id]}</p>
          </section>
        ))}
      </div>
    </div>
  )
}
