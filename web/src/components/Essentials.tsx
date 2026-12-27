import { useCallback, useEffect, useMemo, useState } from 'react'
import { ArrowLeft, ChevronRight } from 'lucide-react'
import { api } from '../lib/api'
import { openAddress, openHere, useParam } from '../lib/address'
import { formatDate, plural } from '../lib/format'
import { rowClick } from '../lib/rowClick'
import type { ControlStatus, EssentialsAction, EssentialsActionResult, EssentialsDomainResult, EssentialsRating, EssentialsView, ScopedEndpoint } from '../lib/types'
import { Loading } from './Loading'
import { button, field, inputStyle, label, link, primary } from './styles'
import { StatusBadge } from './ui'
import { useCapped } from './capped'
import { scrollable } from '../lib/scrollable'

const RATING: Record<EssentialsRating, { label: string; tone: 'green' | 'amber' | 'red' | 'slate' }> = {
  fully_effective: { label: 'Fully effective', tone: 'green' },
  partially_effective: { label: 'Partially effective', tone: 'amber' },
  not_effective: { label: 'Not effective', tone: 'red' },
  not_assessed: { label: 'Not assessed', tone: 'slate' },
}

function RatingBadge({ rating }: { rating: EssentialsRating }) {
  return <StatusBadge tone={RATING[rating].tone}>{RATING[rating].label}</StatusBadge>
}

/** What ASD's rule gives for the statements that are true. */
export function ratingFrom(action: EssentialsAction, isTrue: string[]): EssentialsRating | null {
  const count = (list: Array<{ id: string }>) => list.filter((s) => isTrue.includes(s.id)).length
  if (count(action.not_effective) > 0) return 'not_effective'
  if (count(action.partially_effective) === 0 && count(action.fully_effective) === action.fully_effective.length) return 'fully_effective'
  return isTrue.length > 0 ? 'partially_effective' : null
}

const ratedActions = (d: EssentialsDomainResult) => d.principles.flatMap((p) => p.actions).filter((a) => a.rating !== 'not_assessed').length
const allActions = (d: EssentialsDomainResult) => d.principles.flatMap((p) => p.actions).length
const sum = (list: number[]) => list.reduce((a, b) => a + b, 0)

/** ASD Essentials: the eight domains, or everything in the one that is open. */
export function Essentials({ canRate, download }: { canRate: boolean; download: React.ReactNode }) {
  const [view, setView] = useState<EssentialsView | null>(null)
  const [failed, setFailed] = useState(false)
  const [open] = useParam('domain', '')
  useEffect(() => {
    api.essentials().then(setView, () => setFailed(true))
  }, [])

  if (failed) return <p className="py-10 text-center text-sm text-critical">ASD Essentials could not be loaded. Reload the page to try again.</p>
  if (!view) return <Loading />

  const domain = view.assessment.domains.find((d) => d.id === open)
  return domain ? <Domain key={domain.id} view={view} domain={domain} canRate={canRate} onRated={setView} /> : <Domains view={view} download={download} />
}

function Endpoints({ list }: { list: ScopedEndpoint[] }) {
  const [shown, more] = useCapped(list)
  return (
    <>
      <span className="inline-flex flex-wrap gap-x-3 gap-y-1">
        {shown.map((e) => (
          <button key={e.id} type="button" onClick={() => openAddress('/endpoints', { endpoint: e.id })} className={link}>
            {e.hostname}
          </button>
        ))}
      </span>
      {more && <span className="block">{more}</span>}
    </>
  )
}

function Domains({ view, download }: { view: EssentialsView; download: React.ReactNode }) {
  const { framework, assessment } = view
  const done = sum(assessment.domains.map(ratedActions))
  return (
    <section className="panel">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-rule px-5 py-4">
        <div className="max-w-3xl">
          <h2 className="text-base font-semibold text-ink">
            {done} of {sum(assessment.domains.map(allActions))} actions rated
          </h2>
          <p className="mt-1 text-sm text-ink-2">
            ASD published these in October 2026 to replace the Essential Eight. An assessor rates each action in each domain. Numbat shows what it already knows, and never gives a rating
            itself.
          </p>
        </div>
        {download}
      </div>
      {(view.unplaced ?? []).length > 0 && (
        <p className="border-b border-rule px-5 py-3 text-sm text-ink-2">
          Say what {view.unplaced!.length === 1 ? 'this endpoint is' : 'these endpoints are'} for. Until then, {view.unplaced!.length === 1 ? 'it is' : 'they are'} in no domain:{' '}
          <Endpoints list={view.unplaced!} />{' '}
          {view.unplaced!.length > 1 && (
            <button type="button" onClick={() => openAddress('/endpoints', { show: 'nodomain' })} className={link}>
              Choose for several at once
            </button>
          )}
        </p>
      )}
      <div ref={scrollable('ASD Essentials')} className="relative overflow-x-auto">
        <table className="data-table lg:min-w-[52rem]">
          <thead>
            <tr>
              <th>Domain</th>
              <th>Phase</th>
              <th>Fully effective</th>
              <th>Partially effective</th>
              <th>Not effective</th>
              <th>Not assessed</th>
              <th>Effective</th>
            </tr>
          </thead>
          <tbody>
            {assessment.domains.map((d) => (
              <tr key={d.id} className="cursor-pointer" onClick={rowClick(() => openHere({ tab: 'essentials', domain: d.id }))}>
                <td className="max-w-md">
                  <button type="button" onClick={() => openHere({ tab: 'essentials', domain: d.id })} className={`text-left ${link}`}>
                    {d.name}
                  </button>
                  <div className="mt-0.5 text-muted">{framework.domains.find((x) => x.id === d.id)?.description}</div>
                </td>
                <td data-label="Phase">{d.phase ?? 'All'}</td>
                <td data-label="Fully effective">{d.fully_effective}</td>
                <td data-label="Partially effective">{d.partially_effective}</td>
                <td data-label="Not effective" className={d.not_effective > 0 ? 'font-semibold text-critical' : ''}>
                  {d.not_effective}
                </td>
                <td data-label="Not assessed">{d.not_assessed}</td>
                <td data-label="Effective" className="font-semibold">
                  {d.percent === undefined ? <span className="font-normal text-muted">Not started</span> : `${d.percent}%`}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="border-t border-rule px-5 py-3 text-sm text-muted">
        The numbers count principles. A principle is as good as its weakest action. For the percentage, one that is partially effective counts as half, and one that is not assessed counts as
        nothing. Phases are the order that ASD recommends.{' '}
        <a href={framework.source} target="_blank" rel="noreferrer" className={link}>
          Read ASD Essentials
        </a>
        , version {framework.version}. © Commonwealth of Australia 2026, CC BY 4.0.
      </p>
    </section>
  )
}

function Domain({ view, domain, canRate, onRated }: { view: EssentialsView; domain: EssentialsDomainResult; canRate: boolean; onRated: (view: EssentialsView) => void }) {
  const about = view.framework.domains.find((d) => d.id === domain.id)
  const endpoints = view.domains?.[domain.id]?.endpoints ?? []
  const principles = useMemo(() => new Map(view.framework.principles.map((p) => [p.id, p])), [view.framework])
  return (
    <div>
      <button type="button" onClick={() => openHere({ tab: 'essentials' })} className={`mb-4 ${button}`}>
        <ArrowLeft aria-hidden className="h-4 w-4" />
        All domains
      </button>
      <section className="panel">
        <div className="border-b border-rule px-5 py-4">
          <h2 className="text-base font-semibold text-ink">
            {domain.name}: {domain.percent === undefined ? 'not started' : `${domain.percent}% effective`}
          </h2>
          <p className="mt-1 text-sm text-ink-2">
            {about?.description} {ratedActions(domain)} of {allActions(domain)} actions rated.
          </p>
          {domain.phase && (
            <p className="mt-2 text-sm text-ink-2">
              {endpoints.length === 0 ? (
                "No endpoint is in this domain. You can put one here in the settings on its own page."
              ) : (
                <>
                  Endpoints in this domain: <Endpoints list={endpoints} />
                </>
              )}
            </p>
          )}
        </div>
        <ul className="divide-y divide-rule text-sm">
          {domain.principles.map((p) => {
            const principle = principles.get(p.id)
            return (
              <li key={p.id}>
                <details className="group">
                  <summary className="own-arrow flex items-start gap-3 px-5 py-3 hover:bg-paper">
                    <ChevronRight aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-90" />
                    <span className="flex min-w-0 flex-1 flex-wrap items-start gap-x-4 gap-y-1">
                      <span className="min-w-0 flex-1 basis-56 font-medium text-ink">{p.name}</span>
                      <span className="w-40 shrink-0">
                        <RatingBadge rating={p.rating} />
                      </span>
                    </span>
                  </summary>
                  <div className="px-5 pb-5 sm:pl-12">
                    <p className="max-w-4xl text-ink-2">{principle?.text}</p>
                    <ul className="mt-3 divide-y divide-rule border-t border-rule">
                      {p.actions.map((a) => {
                        const action = principle?.actions.find((x) => x.id === a.id)
                        return action && <Action key={a.id} view={view} domain={domain} action={action} result={a} canRate={canRate} onRated={onRated} />
                      })}
                    </ul>
                  </div>
                </details>
              </li>
            )
          })}
        </ul>
      </section>
    </div>
  )
}

function Action({
  view,
  domain,
  action,
  result,
  canRate,
  onRated,
}: {
  view: EssentialsView
  domain: EssentialsDomainResult
  action: EssentialsAction
  result: EssentialsActionResult
  canRate: boolean
  onRated: (view: EssentialsView) => void
}) {
  const [rating, setRating] = useState(false)
  const record = result.record
  const found = view.domains?.[domain.id]?.findings?.[action.id] ?? []
  const disagrees = result.rating === 'fully_effective' && found.some((f) => f.status === 'fail' || f.status === 'partial')
  return (
    <li className="py-4">
      <div className="flex flex-wrap items-start gap-x-4 gap-y-1">
        <p className="min-w-0 max-w-4xl flex-1 basis-72 font-medium text-ink">
          {action.text} <span className="whitespace-nowrap font-mono font-normal text-muted">{action.id}</span>
        </p>
        <span className="w-40 shrink-0">
          <RatingBadge rating={result.rating} />
        </span>
      </div>
      {record && (
        <p className="mt-1 max-w-4xl text-ink-2">
          {result.lapsed && <span className="font-semibold text-warning">Rated {RATING[record.rating].label.toLowerCase()}, but the review is overdue. </span>}
          {record.reason}{' '}
          <span className="text-muted">
            {record.assessed_by}, {formatDate(record.created_at)}. {result.lapsed ? 'Was due for review' : 'Review by'} {formatDate(record.expires_at)}.
            {record.evidence_ref && ` Evidence: ${record.evidence_ref}.`}
          </span>
        </p>
      )}
      {found.length > 0 && (
        <ul className="mt-3 space-y-1.5" aria-label="Found on the endpoints in this domain">
          {found.map((f) => (
            <li key={f.evidence} className="flex flex-wrap items-start gap-x-4 gap-y-0.5">
              <span className="w-28 shrink-0">
                <StatusBadge tone={KNOWN[f.status].tone}>{FOUND[f.status]}</StatusBadge>
              </span>
              <span className="min-w-0 max-w-4xl flex-1 basis-72 text-ink-2">{f.evidence}</span>
            </li>
          ))}
        </ul>
      )}
      {disagrees && <p className="mt-2 font-semibold text-warning">Check this rating. It does not match what Numbat found on these endpoints.</p>}
      <Known view={view} action={action} />
      {rating ? (
        <RatingForm
          action={action}
          domain={domain}
          before={result}
          onClose={() => setRating(false)}
          onRated={(next) => {
            setRating(false)
            onRated(next)
          }}
        />
      ) : (
        canRate && (
          <button type="button" onClick={() => setRating(true)} aria-label={`${record ? 'Rate again' : 'Rate this action'}: ${action.id}`} className={`mt-3 ${button}`}>
            {record ? 'Rate again' : 'Rate this action'}
          </button>
        )
      )}
    </li>
  )
}

const KNOWN: Record<ControlStatus, { label: string; tone: 'green' | 'amber' | 'red' | 'slate'; order: number }> = {
  fail: { label: 'Not met', tone: 'red', order: 0 },
  partial: { label: 'Partly met', tone: 'amber', order: 1 },
  not_assessed: { label: 'No evidence', tone: 'slate', order: 2 },
  pass: { label: 'Met', tone: 'green', order: 3 },
}

/** How a check on the endpoints in a domain went. */
const FOUND: Record<ControlStatus, string> = { fail: 'Problem', partial: 'Some problems', not_assessed: 'Cannot tell', pass: 'As it should be' }

/** The controls that ASD lists for an action, with what Numbat has found out about them. */
function Known({ view, action }: { view: EssentialsView; action: EssentialsAction }) {
  const listed = [...new Set((action.references ?? []).flatMap((r) => r.controls))]
  const known = listed
    .filter((c) => c in view.evidence)
    .map((c) => ({ id: c, ...view.evidence[c] }))
    .sort((a, b) => KNOWN[a.status].order - KNOWN[b.status].order)
  const notMet = known.filter((c) => c.status !== 'pass').length
  const [shown, more] = useCapped(known)
  return (
    <details className="mt-2">
      <summary className="text-ink-2 hover:text-ink">
        {known.length === 0
          ? 'Where evidence may be'
          : `Across the organisation, Numbat has evidence on ${plural(known.length, 'related control')}${notMet === 0 ? '' : known.length === 1 ? ', not fully met' : `, ${notMet} of them not fully met`}`}
      </summary>
      <div className="mt-2 pl-6">
        {known.length > 0 && (
          <>
            <ul className="divide-y divide-rule">
              {shown.map((c) => (
                <li key={c.id} className="flex flex-wrap items-start gap-x-4 gap-y-1 py-2">
                  <span className="w-28 shrink-0">
                    <StatusBadge tone={KNOWN[c.status].tone}>{KNOWN[c.status].label}</StatusBadge>
                  </span>
                  <span className="min-w-0 max-w-4xl flex-1 basis-72">
                    <span className="text-ink">{c.statement}</span> <span className="whitespace-nowrap font-mono text-muted">{c.id}</span>
                    <span className="block text-muted">{c.evidence}</span>
                  </span>
                </li>
              ))}
            </ul>
            {more}
            <p className="mt-2 text-muted">Check how much of this is true for this domain.</p>
          </>
        )}
        <dl className="mt-3 space-y-1 text-muted">
          <dt className="font-medium text-ink-2">Controls that ASD lists for this action</dt>
          {(action.references ?? []).map((r) => (
            <dd key={r.framework}>
              {r.framework}: {r.controls.join(', ')}
            </dd>
          ))}
          {action.techniques && (
            <>
              <dt className="pt-2 font-medium text-ink-2">Attack techniques it works against</dt>
              <dd>{action.techniques.join(', ')}</dd>
            </>
          )}
        </dl>
      </div>
    </details>
  )
}

const MIN_REASON = 20

function RatingForm({
  action,
  domain,
  before,
  onClose,
  onRated,
}: {
  action: EssentialsAction
  domain: EssentialsDomainResult
  before: EssentialsActionResult
  onClose: () => void
  onRated: (view: EssentialsView) => void
}) {
  const [isTrue, setIsTrue] = useState<string[]>(before.record?.statements ?? [])
  const [chosen, setChosen] = useState<EssentialsRating | ''>(before.record?.rating ?? '')
  const [reason, setReason] = useState('')
  const [evidenceRef, setEvidenceRef] = useState(before.record?.evidence_ref ?? '')
  const [validDays, setValidDays] = useState(365)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const suggested = ratingFrom(action, isTrue)
  const tooShort = reason.trim().length < MIN_REASON

  const toggle = useCallback(
    (id: string) => {
      const next = isTrue.includes(id) ? isTrue.filter((x) => x !== id) : [...isTrue, id]
      setIsTrue(next)
      setChosen(ratingFrom(action, next) ?? '')
    },
    [action, isTrue],
  )
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!chosen) return
    setSaving(true)
    setError('')
    try {
      onRated(
        await api.rateEssentials({ action: action.id, domain: domain.id, rating: chosen, statements: isTrue, reason: reason.trim(), evidence_ref: evidenceRef.trim(), valid_days: validDays }),
      )
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The rating could not be saved')
      setSaving(false)
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} aria-label={`Rate ${action.id}`} className="mt-3 border-t border-rule pt-4">
      <p className="font-semibold text-ink">Which of these are true for {domain.name.toLowerCase()}?</p>
      <div className="mt-3 grid gap-x-8 gap-y-5 lg:grid-cols-3">
        {(
          [
            ['Not effective', action.not_effective],
            ['Partially effective', action.partially_effective],
            ['Fully effective', action.fully_effective],
          ] as const
        ).map(([name, statements]) => (
          <fieldset key={name} className="min-w-0">
            <legend className="mb-1.5 font-medium text-ink-2">{name}</legend>
            <div className="space-y-2">
              {statements.map((s) => (
                <label key={s.id} className="flex items-start gap-2 text-ink">
                  <input type="checkbox" className="mt-0.5" checked={isTrue.includes(s.id)} onChange={() => toggle(s.id)} />
                  <span>
                    {s.text} <span className="whitespace-nowrap font-mono text-xs text-muted">{s.id}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
        ))}
      </div>
      <div className="mt-5 grid gap-4 md:grid-cols-4">
        <label className={label}>
          Rating
          <select value={chosen} onChange={(e) => setChosen(e.target.value as EssentialsRating)} className={field}>
            <option value="" disabled>
              Choose
            </option>
            <option value="fully_effective">Fully effective</option>
            <option value="partially_effective">Partially effective</option>
            <option value="not_effective">Not effective</option>
            {before.record && <option value="not_assessed">Not assessed</option>}
          </select>
        </label>
        <label className={`${label} md:col-span-2`}>
          How you know
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="What was checked, when, and any gaps" className={field} />
        </label>
        <label className={label}>
          Evidence reference (optional)
          <input value={evidenceRef} onChange={(e) => setEvidenceRef(e.target.value)} placeholder="Ticket or document" className={field} />
        </label>
      </div>
      {chosen && chosen !== 'not_assessed' && suggested && suggested !== chosen && (
        <p className="mt-3 text-ink-2">
          By ASD's rule, the statements above give {RATING[suggested].label.toLowerCase()}. You can decide otherwise, but say why.
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-3">
        <label className="font-medium text-ink-2">
          Review again in{' '}
          <select value={validDays} onChange={(e) => setValidDays(Number(e.target.value))} className={inputStyle}>
            <option value={90}>3 months</option>
            <option value={180}>6 months</option>
            <option value={365}>12 months</option>
          </select>
        </label>
        <button type="submit" disabled={saving || tooShort || !chosen} className={primary}>
          Save rating
        </button>
        <button type="button" onClick={onClose} className={button}>
          Cancel
        </button>
        {error ? (
          <span role="alert" className="text-critical">
            {error}
          </span>
        ) : (
          tooShort && <span className="text-muted">Say how you know, in at least {MIN_REASON} characters.</span>
        )}
      </div>
    </form>
  )
}
