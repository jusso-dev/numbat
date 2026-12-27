import { useState } from 'react'
import { ago, formatNumber, plural } from '../../lib/format'
import { when } from '../../lib/heal'
import { REPEATS, bySeverity, countProblems, repeatName, type ScanKind, type Target } from '../../lib/scans'
import type { ScanFinding, ScanRun } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { button, field } from '../paths/PathDetail'
import { StatusBadge } from '../ui'
import { OpenButton } from '../OpenButton'
import { dangerButton } from '../styles'

const TONE = { critical: 'red', high: 'amber' } as Record<string, 'red' | 'amber'>
const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)
const sameAs = (a: ScanFinding) => (b: ScanFinding) => a.title === b.title && a.host === b.host && a.port === b.port

const AREA: Record<string, string> = { dns_email: 'its email records', tls: 'its certificate and encryption', header: 'its web page' }

function Finding({ f, isNew, onOpenPaths }: { f: ScanFinding; isNew: boolean; onOpenPaths?: (query: string) => void }) {
  return (
    <li className="grid gap-x-4 gap-y-1 py-4 sm:grid-cols-[5rem_1fr]">
      <div><StatusBadge tone={TONE[f.severity] ?? 'slate'}>{f.severity === 'info' ? 'Note' : capital(f.severity)}</StatusBadge></div>
      <div className="min-w-0 space-y-1">
        <h5 className="font-medium text-ink">
          {f.title}
          {isNew && <span className="ml-2 font-normal text-warning">New since the scan before</span>}
        </h5>
        <p className="text-ink-2">{f.description}</p>
        <p className="text-ink-2"><span className="font-medium text-ink">What to do:</span> {f.remediation}</p>
        <p className="break-words text-muted">What Numbat saw: {f.evidence}</p>
        {f.metadata?.last_seen && <p className="text-muted">Last seen {when(f.metadata.last_seen)}. It could not be checked this time.</p>}
        {f.port === 3389 && onOpenPaths && f.severity === 'high' && (
          <button type="button" onClick={() => onOpenPaths(f.host ?? '')} className="font-medium text-accent hover:underline">See where this could lead</button>
        )}
      </div>
    </li>
  )
}

function Findings({ run, findings, onOpenPaths }: { run: ScanRun; findings: ScanFinding[]; onOpenPaths?: (query: string) => void }) {
  const fresh = run.diff?.new_findings ?? []
  return (
    <ul className="divide-y divide-rule">
      {[...findings].sort(bySeverity).map((f) => <Finding key={f.id} f={f} isNew={fresh.some(sameAs(f))} onOpenPaths={onOpenPaths} />)}
    </ul>
  )
}

/** Each machine on a network with what it offers, the ones nobody looks after first. */
function Machines({ run }: { run: ScanRun }) {
  return (
    <ul className="divide-y divide-rule-strong">
      {(run.machines ?? []).map((m) => (
        <li key={m.host} className="py-5 first:pt-0">
          <h4 className="text-base font-semibold text-ink">{m.enrolled ? `${m.hostname} (${m.host})` : m.host}</h4>
          <p className={m.enrolled ? 'text-muted' : 'text-warning'}>
            {m.enrolled ? 'Enrolled in Numbat' : 'Nobody has enrolled this machine. Find out who owns it, then enrol it or take it off the network.'}
          </p>
          <Findings run={run} findings={run.findings.filter((f) => f.host === m.host)} />
        </li>
      ))}
    </ul>
  )
}

function Details({ t, run, canRun, onScan, onOpenPaths }: { t: Target; run: ScanRun; canRun: boolean; onScan: (kind: ScanKind, target: string) => void; onOpenPaths?: (query: string) => void }) {
  const s = run.summary
  const names = s.certificate_names ?? []
  const missed = (s.not_checked ?? []).map((a) => AREA[a] ?? a)
  const fixed = run.diff?.resolved_findings ?? []
  return (
    <div className="space-y-6">
      {missed.length > 0 && <p className="text-warning">Numbat could not check {missed.join(' or ')} this time. Anything it found there before is still listed.</p>}
      {t.kind === 'external' && (
        <p className="text-ink-2">
          {s.ports_open?.length ? `Open ports: ${s.ports_open.join(', ')}` : 'No port answered'}
          {s.ports_checked ? ` (${formatNumber(s.ports_checked)} checked).` : '.'}
          {!s.ports_open?.length && ' That is good if nothing here is meant to be public. If something is, check that this server can reach it.'}
        </p>
      )}
      {t.kind === 'lan' && <p className="text-ink-2">{plural(s.hosts_answered ?? 0, 'machine')} answered, of {formatNumber(s.hosts_checked ?? 0)} addresses tried.</p>}
      {run.findings.length === 0 ? <p className="text-ink-2">Nothing found.</p> : t.kind === 'lan' ? <Machines run={run} /> : <Findings run={run} findings={run.findings} onOpenPaths={onOpenPaths} />}
      {fixed.length > 0 && (
        <div>
          <h4 className="font-medium text-ink">Fixed since the scan before</h4>
          <ul className="mt-1 list-disc pl-5 text-ink-2">{fixed.map((f) => <li key={f.id}>{f.title}{t.kind === 'lan' && `, on ${f.host}`}</li>)}</ul>
        </div>
      )}
      {names.length > 0 && (
        <div>
          <h4 className="font-medium text-ink">Other names on its certificate</h4>
          <p className="text-ink-2">Attackers read these too. They are often test sites that nobody meant to publish.</p>
          <ul className="mt-2 space-y-1.5">
            {names.map((n) => (
              <li key={n} className="flex flex-wrap items-center gap-x-4 text-ink">
                {n}
                {canRun && !n.startsWith('*') && <button type="button" aria-label={`Scan it: ${n}`} onClick={() => onScan('external', n)} className="font-medium text-accent hover:underline">Scan it</button>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

/** One thing that gets scanned: how it is, what changed, and how often it is looked at. */
export function TargetCard({
  t,
  canRun,
  busy,
  onScan,
  onRepeat,
  onForget,
  onOpenPaths,
}: {
  t: Target
  canRun: boolean
  busy: boolean
  onScan: (kind: ScanKind, target: string) => void
  onRepeat: (t: Target, hours: number) => void
  onForget: (t: Target) => Promise<void>
  onOpenPaths?: (query: string) => void
}) {
  const [open, setOpen] = useState(false)
  const { run, schedule } = t
  const fresh = run?.diff?.new_findings.filter((f) => f.severity !== 'info').length ?? 0
  const fixed = run?.diff?.resolved_findings.filter((f) => f.severity !== 'info').length ?? 0
  const elsewhere = run && !run.collector_name.startsWith('numbat-') ? run.collector_name : ''
  const strangers = run?.machines?.filter((m) => !m.enrolled).length ?? 0
  const hours = schedule?.enabled ? schedule.interval_hours : 0
  const problems = run ? countProblems(run.findings) : ''
  return (
    <li className="py-4 text-sm" data-testid="scan-target">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h3 className="break-all text-base font-semibold text-ink">
            {run ? <OpenButton open={open} onClick={() => setOpen(!open)} label={`${open ? 'Hide' : 'Show'} results for ${t.target}`}><span className="font-semibold">{t.target}</span></OpenButton> : t.target}
          </h3>
          <p className={`text-ink-2 ${run ? 'pl-6' : ''}`}>
            {!run && 'Not scanned yet'}
            {run && !problems && strangers === 0 && 'No problems found'}
            {[...problems.split(', '), strangers > 0 && `${plural(strangers, 'machine')} nobody has enrolled`].filter(Boolean).map((said, i) => (
              <span key={String(said)}>
                {i > 0 && ', '}
                <span className={/critical/.test(String(said)) ? 'font-semibold text-critical' : /high|nobody/.test(String(said)) ? 'font-semibold text-warning' : ''}>{said}</span>
              </span>
            ))}
          </p>
          {run && (
            <p className="pl-6 text-muted">
              Scanned {ago(run.completed_at).toLowerCase()}{elsewhere && ` by the collector ${elsewhere}`}
              {run.diff && (fresh + fixed === 0 ? '. Nothing has changed since the scan before' : `. Since the scan before: ${[fresh && `${formatNumber(fresh)} new`, fixed && `${formatNumber(fixed)} fixed`].filter(Boolean).join(', ')}`)}.
            </p>
          )}
          {schedule?.last_error && (
            <p className="text-critical">The last try did not work: {schedule.last_error}. {schedule.next_run_at && `It tries again ${when(schedule.next_run_at)}.`}</p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {canRun && !elsewhere && (
            <button type="button" disabled={busy} aria-label={`${busy ? 'Scanning' : run ? 'Scan again' : 'Scan now'}: ${t.target}`} onClick={() => onScan(t.kind, t.target)} className={button}>
              {busy ? 'Scanning' : run ? 'Scan again' : 'Scan now'}
            </button>
          )}
        </div>
      </div>
      {open && run && (
        <div className="mt-5 border-t border-rule pt-5">
          <Details t={t} run={run} canRun={canRun} onScan={onScan} onOpenPaths={onOpenPaths} />
          {canRun && (
            <div className="mt-6 flex flex-wrap items-end gap-3 border-t border-rule pt-5">
              {!elsewhere && (
                <label className="font-medium text-ink-2">
                  Scan it again
                  <select value={hours} onChange={(e) => onRepeat(t, Number(e.target.value))} className={`${field} font-normal`}>
                    {!REPEATS.some(([h]) => h === hours) && <option value={hours}>{repeatName(hours)}</option>}
                    {REPEATS.map(([h, label]) => <option key={h} value={h}>{label}</option>)}
                  </select>
                </label>
              )}
              <ConfirmButton label="Remove" title={`Remove ${t.target}?`} confirm="Remove it" className={dangerButton} onConfirm={() => onForget(t)}>
                <p>Its results go, along with any attack path that came from them, and it is no longer scanned.</p>
              </ConfirmButton>
            </div>
          )}
        </div>
      )}
      {!open && schedule?.enabled && !schedule.last_error && (
        <p className={`text-muted ${run ? 'pl-6' : ''}`}>{repeatName(hours)}. Next {when(schedule.next_run_at)}.</p>
      )}
    </li>
  )
}
