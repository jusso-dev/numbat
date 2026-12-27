import { useEffect, useState, type ReactNode } from 'react'
import { useCapped } from '../components/capped'
import { Loading } from '../components/Loading'
import { PageActions } from '../components/PageActions'
import { button, link } from '../components/styles'
import { StatusBadge } from '../components/ui'
import { api, formatShortDate } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import type { CloudFinding, CloudResource, CloudService, Principal } from '../lib/types'

const RANK = { critical: 0, high: 1, medium: 2, low: 3 }
const TONE = { critical: 'red', high: 'amber', medium: 'slate', low: 'slate' } as const
const code = 'font-mono text-xs text-ink'
/** What each service can be checked for, and how to begin. */
const CONNECT: Record<string, ReactNode> = {
  azure: (
    <>
      Numbat can look for open networks, public storage, too many owners and Defender plans that are off. It only reads. Give the app that you use for Microsoft 365 the Reader role in Azure, set{' '}
      <code className={code}>NUMBAT_AZURE=true</code>, and restart the server.
    </>
  ),
  azure_devops: (
    <>
      Numbat can look for public projects, branches that one person can change alone, and pipelines that reach too far. Add the app that you use for Microsoft 365 to your organisation, set{' '}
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
  const by = (status: CloudFinding['status']) => snap.findings.filter((f) => f.status === status).sort((a, b) => RANK[a.severity] - RANK[b.severity])
  const [failed, unknown, passed, nothing] = [by('fail'), by('not_assessed'), by('pass'), by('not_applicable')]
  const [advice, more] = useCapped(snap.advice)
  const checked = failed.length + passed.length
  return (
    <div className="space-y-8 text-sm">
      <div>
        <h2 className={heading}>
          {service.name}: {checked === 0 ? 'nothing could be checked' : failed.length === 0 ? `${checked} of ${checked + unknown.length} checks pass` : `${failed.length} of ${checked + unknown.length} checks need attention`}
          {checked > 0 && unknown.length > 0 && `, and ${unknown.length} ${unknown.length === 1 ? 'is' : 'are'} not known`}
        </h2>
        <p className="mt-0.5 text-ink-2">
          {snap.scope.length > 3 ? `${snap.scope.slice(0, 3).join(', ')} and ${formatNumber(snap.scope.length - 3)} more` : snap.scope.join(', ')}. Read {formatShortDate(snap.synced_at)}.
        </p>
      </div>
      {failed.length > 0 && <Rows list={failed} />}
      {unknown.length > 0 && (
        <section>
          <h3 className={heading}>Not known</h3>
          <p className="mb-3 mt-1 text-ink-2">These do not count as passed.</p>
          <Rows list={unknown} />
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
      {(passed.length > 0 || nothing.length > 0) && (
        <details>
          <summary className="cursor-pointer font-medium text-ink">
            {[passed.length > 0 && plural(passed.length, 'check passes', 'checks pass'), nothing.length > 0 && plural(nothing.length, 'has nothing to look at', 'have nothing to look at')].filter(Boolean).join(', and ')}
          </summary>
          <ul className="mt-3 panel-list">
            {[...passed, ...nothing].map((f) => (
              <li key={f.id} className="py-2.5">
                <p className="text-ink">{f.title}</p>
                <p className="mt-0.5 text-ink-2">{f.found}</p>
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
      {(canSeePaths || canSync) && (
        <PageActions>
          {canSeePaths && (
            <button type="button" onClick={() => onInspectAttackPaths?.(attackPathQuery)} className={button}>
              See attack paths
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
