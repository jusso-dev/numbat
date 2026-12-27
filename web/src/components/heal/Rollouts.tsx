import { useState, type ReactNode } from 'react'
import { api, saveFile } from '../../lib/api'
import { formatNumber } from '../../lib/format'
import {
  GROUP_NAME, OUTCOME, capital, changes, countOutcomes, endpoints, heldText, nextGroup, outcomeOf, taskDetail, whatItDoes, when, type Outcome,
} from '../../lib/heal'
import type { BenchmarkFix, HealJob, HealTask, Principal } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { CopyButton } from '../Copyable'
import { button, field, primary } from '../paths/PathDetail'
import { StatusBadge } from '../ui'
import { dangerButton } from '../styles'
import { scrollable } from '../../lib/scrollable'

export type Act = (work: () => Promise<unknown>, done: string) => Promise<void>

const MIN_REASON = 10
const BAD: Outcome[] = ['failed', 'stopped']

/** One table of endpoints, with the ones that need attention first. */
export function EndpointTable({ name, rows }: { name: string; rows: Array<{ id: string; hostname: string; group: string; result: string; detail?: string; bad?: boolean }> }) {
  return (
    <div ref={scrollable(name)} className="relative mt-3 max-h-96 overflow-auto">
      <table className="data-table lg:min-w-[36rem]">
        <thead>
          <tr>
            {['Endpoint', 'Group', 'Result', 'Detail'].map((h) => (
              <th key={h} scope="col">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody className="text-ink-2">
          {rows.map((r) => (
            <tr key={r.id}>
              <th scope="row" className="font-medium text-ink">{r.hostname}</th>
              <td data-label="Group">{GROUP_NAME[r.group] ?? r.group}</td>
              <td data-label="Result" className={r.bad ? 'font-medium text-critical' : undefined}>{r.result}</td>
              <td className="max-w-md break-words">{r.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function JobEndpoints({ job }: { job: HealJob }) {
  const order = Object.keys(OUTCOME) as Outcome[]
  const rank = (t: HealTask) => job.target_rings.indexOf(t.ring) + order.indexOf(outcomeOf(t)) * 10
  return (
    <EndpointTable
      name={`Endpoints for ${job.title}`}
      rows={[...job.tasks]
        .sort((a, b) => rank(a) - rank(b))
        .map((t) => ({
          id: t.id,
          hostname: t.hostname,
          group: t.ring,
          result: OUTCOME[outcomeOf(t)],
          detail: taskDetail(t),
          bad: BAD.includes(outcomeOf(t)),
        }))}
    />
  )
}

export function Command({ text }: { text: string }) {
  return (
    <div className="flex items-start gap-2">
      <code className="min-w-0 flex-1 break-words rounded-md bg-paper-2 px-3 py-2 font-mono text-xs text-ink">{text}</code>
      <CopyButton text={text} label="Copy the command" />
    </div>
  )
}

function Record({ job, act }: { job: HealJob; act: Act }) {
  return (
    <button type="button" onClick={() => void act(async () => saveFile(await api.changeRecord(job.id)), '')} className={button}>
      Download the change record
    </button>
  )
}

function More({ job, act }: { job: HealJob; act: Act }) {
  // Somebody who decides about an app has the command in front of them already.
  const shown = job.approval_status === 'pending' && !job.benchmark_fix_id
  return (
    <details className="text-sm">
      <summary className="w-fit cursor-pointer text-ink-2 hover:text-ink">{shown ? 'Endpoints' : 'Command and endpoints'}</summary>
      <div className="mt-3">
        {!shown && job.tasks[0] && <Command text={job.tasks[0].command_preview} />}
        <JobEndpoints job={job} />
        <div className="mt-4"><Record job={job} act={act} /></div>
      </div>
    </details>
  )
}

const BAR: Array<[string, Outcome[]]> = [
  ['bg-good-mark', ['done']],
  ['bg-accent', ['checking']],
  ['bg-critical', ['failed']],
  ['bg-rule-field', ['offline', 'stopped', 'unproven']],
]

/** How far each group has got, and how it went. */
function Progress({ job }: { job: HealJob }) {
  const groups = job.target_rings.map((g) => ({ g, tasks: changes(job).filter((t) => t.ring === g) })).filter((x) => x.tasks.length > 0)
  const current = job.target_rings.indexOf(job.current_ring)
  return (
    <ol aria-label="Progress by group" className="grid gap-4 sm:grid-cols-3">
      {groups.map(({ g, tasks }) => {
        const started = job.approval_status === 'approved' && job.target_rings.indexOf(g) <= current
        return (
          <li key={g}>
            <div aria-hidden className="flex h-1.5 overflow-hidden rounded-sm bg-paper-3">
              {BAR.map(([colour, outcomes]) => (
                <div key={colour} className={colour} style={{ width: `${(tasks.filter((t) => outcomes.includes(outcomeOf(t))).length / tasks.length) * 100}%` }} />
              ))}
            </div>
            <p className="mt-2 font-medium text-ink">{GROUP_NAME[g] ?? g}</p>
            <p className="text-ink-2">
              {started
                ? countOutcomes(tasks).map(([o, n]) => `${formatNumber(n)} ${OUTCOME[o].toLowerCase()}`).join('; ')
                : `${endpoints(tasks.length)}${groups.length > 1 ? (g === groups[0].g ? ', first' : ', after that') : ''}`}
            </p>
          </li>
        )
      })}
    </ol>
  )
}

function Exceptions({ job }: { job: HealJob }) {
  const said = [
    job.four_eyes_override && 'The same person asked for this and approved it.',
    job.window_override && 'It was approved to run outside its maintenance window.',
  ].filter(Boolean)
  return said.length > 0 ? <p className="text-warning">{said.join(' ')}</p> : null
}

function Card({ job, status, children }: { job: HealJob; status: ReactNode; children: ReactNode }) {
  return (
    <li className="panel space-y-4 p-5 text-sm" data-testid="rollout">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <h3 className="text-base font-semibold text-ink">{job.title}</h3>
        {status}
      </div>
      {children}
    </li>
  )
}

/** What a fix does. A setting's own title does not say why it matters, so its description is used. */
function does(job: HealJob, settings: BenchmarkFix[], where = '') {
  const setting = settings.find((s) => s.id === job.benchmark_fix_id)
  return setting ? `${setting.description}${where && ` It changes${where.replace(' on ', ' ')}.`}` : `${whatItDoes(job)}${where}.`
}

/** The site that an address is for, as the browser reads it. */
function siteOf(address: string) {
  try {
    return new URL(address).hostname
  } catch {
    return address
  }
}

/** What approving would do. People write the title and the name of the app themselves, so the command is always there too. */
function Summary({ job, settings }: { job: HealJob; settings: BenchmarkFix[] }) {
  const n = changes(job).length
  const left = job.tasks.filter((t) => outcomeOf(t) === 'read-only').length
  const command = settings.some((s) => s.id === job.benchmark_fix_id) ? '' : job.tasks[0]?.command_preview
  return (
    <>
    <p className="text-ink-2">
      {does(job, settings, ` on ${endpoints(n)}`)}{' '}
      {left > 0 && `${endpoints(left)} ${left === 1 ? 'needs' : 'need'} it too, but ${left === 1 ? 'is' : 'are'} read-only and will be left alone. `}
      Asked for by {job.requested_by}, {when(job.created_at)}.
      {job.current_ring === 'broad' && n > 1 && ` No canary or pilot endpoint can try it first, so all ${formatNumber(n)} start together.`}
    </p>
    {job.download_url && <p className="text-ink">The package comes from <strong className="break-all font-semibold">{siteOf(job.download_url)}</strong>.</p>}
    {command && <Command text={command} />}
    </>
  )
}

function Held({ job }: { job: HealJob }) {
  if (!job.dispatch_hold || job.status === 'ring_completed') return null
  const pending = job.approval_status === 'pending'
  return (
    <p className="text-ink-2">
      {heldText(job.dispatch_hold, job.dispatch_opens_at, pending ? 'once approved, ' : '')}
      {pending && !job.respect_maintenance_window && ` ${job.requested_by} asked for it to start sooner.`}
    </p>
  )
}

function Decision({ job, own, lead, act }: { job: HealJob; own: boolean; lead: boolean; act: Act }) {
  const [ticket, setTicket] = useState('')
  const [reason, setReason] = useState('')
  const [now, setNow] = useState(false)
  const [mine, setMine] = useState(false)
  const outsideWindow = Boolean(job.dispatch_hold) && now
  const mustSayWhy = outsideWindow || own
  const ready = (!mustSayWhy || reason.trim().length >= MIN_REASON) && (!own || mine)
  return (
    <form
      className="space-y-3 border-t border-rule pt-4"
      onSubmit={(e) => {
        e.preventDefault()
        void act(
          () => api.approveHealJob(job.id, { reason: reason.trim(), fingerprint: job.fingerprint, changeTicketId: ticket, outsideWindow, selfApproval: own }),
          job.dispatch_hold && !outsideWindow
            ? `Approved. It starts ${job.dispatch_opens_at ? when(job.dispatch_opens_at) : 'when its maintenance window opens'}.`
            : `Approved. ${GROUP_NAME[job.current_ring]} endpoints get it the next time they check in.`,
        )
      }}
    >
      <div className="grid gap-3 sm:grid-cols-[14rem_1fr]">
        <label className="font-medium text-ink-2">
          Change ticket <span className="font-normal text-muted">(optional)</span>
          <input value={ticket} onChange={(e) => setTicket(e.target.value)} placeholder="CHG0048291" className={`${field} font-normal`} />
        </label>
        <label className="font-medium text-ink-2">
          Reason <span className="font-normal text-muted">{mustSayWhy ? `(at least ${MIN_REASON} characters)` : '(optional)'}</span>
          <input value={reason} onChange={(e) => setReason(e.target.value)} className={`${field} font-normal`} />
        </label>
      </div>
      {job.dispatch_hold && (
        <label className="flex items-center gap-2 text-ink-2">
          <input type="checkbox" checked={now} onChange={(e) => setNow(e.target.checked)} />
          Do not wait for the maintenance window. This lasts for 24 hours
        </label>
      )}
      {own && (
        <label className="flex items-center gap-2 text-ink-2">
          <input type="checkbox" checked={mine} onChange={(e) => setMine(e.target.checked)} />
          I asked for this myself, and I am approving it because nobody else can
        </label>
      )}
      <div className="flex flex-wrap gap-2">
        <button type="submit" disabled={!ready} className={lead ? primary : button}>Approve</button>
        {!own && (
          <button type="button" onClick={() => void act(() => api.rejectHealJob(job.id, reason.trim()), 'Rejected. Nothing was changed.')} className={button}>
            Reject
          </button>
        )}
      </div>
    </form>
  )
}

export function Waiting({ job, principal, settings, selfApproval, lead, act }: { job: HealJob; principal: Principal; settings: BenchmarkFix[]; selfApproval: boolean; lead: boolean; act: Act }) {
  const own = job.requested_by.toLowerCase() === principal.email.toLowerCase()
  const canApprove = principal.permissions.includes('heal:approve') && (!own || (selfApproval && principal.role === 'admin'))
  return (
    <Card job={job} status={<StatusBadge tone="amber">Waiting for approval</StatusBadge>}>
      <Summary job={job} settings={settings} />
      <Held job={job} />
      <Progress job={job} />
      <More job={job} act={act} />
      {canApprove && <Decision job={job} own={own} lead={lead} act={act} />}
      {own && !canApprove && <p className="border-t border-rule pt-4 text-ink-2">You asked for this, so someone else has to approve it.</p>}
      {own && principal.permissions.includes('heal:execute') && (
        <button type="button" onClick={() => void act(() => api.cancelHealJob(job.id, 'Withdrawn by the person who asked'), 'Withdrawn. Nothing was changed.')} className={button}>
          Withdraw it
        </button>
      )}
    </Card>
  )
}

const STATE: Record<string, [string, 'red' | 'amber' | 'blue' | 'slate' | 'green']> = {
  halted: ['Stopped after failures', 'red'],
  ring_completed: ['Ready for the next group', 'amber'],
  in_progress: ['Running', 'blue'],
  paused: ['Paused', 'slate'],
}

/** `lead` is for the first card that can move forward: it has the only filled button on the page. */
export function Running({ job, settings, canRun, canOverrule, sample, lead, act }: { job: HealJob; settings: BenchmarkFix[]; canRun: boolean; canOverrule: boolean; sample: boolean; lead: boolean; act: Act }) {
  const next = nextGroup(job)
  const failed = job.tasks.filter((t) => outcomeOf(t) === 'failed')
  const [label, tone] =
    job.status === 'in_progress' && job.dispatch_hold ? ['Waiting for its window', 'slate' as const]
    : job.promote_hold ? ['Checking that it worked', 'blue' as const]
    : (STATE[job.status] ?? [job.status, 'slate' as const])
  const canSample = sample && job.status === 'in_progress' && !job.dispatch_hold && job.tasks.some((t) => t.ring === job.current_ring && t.status === 'queued')
  return (
    <Card job={job} status={<StatusBadge tone={tone}>{label}</StatusBadge>}>
      <p className="text-ink-2">
        {does(job, settings)} Approved by {job.approved_by}.
      </p>
      {failed.length > 0 && (
        <div className="text-ink-2">
          <p className="font-medium text-critical">
            {endpoints(failed.length)} failed
            {job.status === 'halted' && `, which is over the ${job.failure_threshold_pct}% limit, so nothing else will run`}.
          </p>
          <ul className="mt-1 space-y-1">
            {failed.slice(0, 3).map((t) => <li key={t.id} className="break-words">{t.hostname}: {taskDetail(t) || 'it gave no reason'}</li>)}
          </ul>
          {failed.length > 3 && <p className="mt-1 text-muted">The others are in the list below.</p>}
        </div>
      )}
      <Held job={job} />
      {job.promote_hold && next && <p className="text-ink-2">{GROUP_NAME[next]} {next === 'broad' ? 'has' : 'endpoints have'} to wait, because {job.promote_hold}.</p>}
      <Exceptions job={job} />
      <Progress job={job} />
      <More job={job} act={act} />
      {(canRun || (canOverrule && job.promote_hold)) && (
        <div className="flex flex-wrap gap-2 border-t border-rule pt-4">
          {job.promote_hold && next && canOverrule && <WithoutProof job={job} next={next} act={act} />}
          {canRun && job.status === 'ring_completed' && next && !job.promote_hold && (
            <button
              type="button"
              onClick={() =>
                void act(
                  () => api.promoteHealRing(job.id),
                  `Started ${GROUP_NAME[next].toLowerCase()}. ${job.dispatch_hold ? heldText(job.dispatch_hold, job.dispatch_opens_at, '') : 'Those endpoints get it the next time they check in.'}`,
                )
              }
              className={lead ? primary : button}
            >
              {next === 'broad' ? 'Start everyone else' : `Start ${GROUP_NAME[next].toLowerCase()}`}
            </button>
          )}
          {canRun && job.status === 'paused' && (
            <button type="button" onClick={() => void act(() => api.resumeHealJob(job.id), 'Running again.')} className={lead ? primary : button}>Resume</button>
          )}
          {canRun && failed.length > 0 && job.status !== 'paused' && <Retry job={job} act={act} />}
          {canRun && canSample && (
            <>
              <button type="button" onClick={() => void act(() => api.simulateHealRing(job.id, false), 'The sample endpoints ran it and it worked.')} className={lead ? primary : button}>
                Run it on the sample endpoints
              </button>
              <button type="button" onClick={() => void act(() => api.simulateHealRing(job.id, true), 'One sample endpoint failed. This is what you would see.')} className={button}>
                Show me a failure
              </button>
            </>
          )}
          {canRun && (job.status === 'in_progress' || job.status === 'ring_completed') && (
            <button type="button" onClick={() => void act(() => api.pauseHealJob(job.id), 'Paused. No other endpoint will start.')} className={button}>Pause</button>
          )}
          {canRun && <Stop job={job} act={act} />}
        </div>
      )}
    </Card>
  )
}

/** For an urgent fix, when waiting for proof is the bigger risk. */
function WithoutProof({ job, next, act }: { job: HealJob; next: string; act: Act }) {
  const [why, setWhy] = useState('')
  const group = GROUP_NAME[next].toLowerCase()
  return (
    <ConfirmButton
      label={`Start ${group} without waiting`}
      title={`Start ${group} before this is proven?`}
      confirm={`Start ${group}`}
      className={button}
      ready={why.trim().length >= MIN_REASON}
      onConfirm={() => act(() => api.promoteWithoutProof(job.id, why.trim()), `Started ${group} without waiting for proof.`)}
    >
      <p>{capital(job.promote_hold ?? '')}. If the fix does not work or causes trouble, more endpoints will have it.</p>
      <label className="block pt-2 font-medium text-ink-2">
        Reason <span className="font-normal text-muted">(at least {MIN_REASON} characters, kept in the audit log)</span>
        <input value={why} onChange={(e) => setWhy(e.target.value)} className={`${field} font-normal`} />
      </label>
    </ConfirmButton>
  )
}

function Retry({ job, act }: { job: HealJob; act: Act }) {
  return (
    <button
      type="button"
      onClick={() => void act(() => api.retryFailedHealTasks(job.id), 'The endpoints that failed will try again the next time they check in.')}
      className={button}
    >
      Try the failed endpoints again
    </button>
  )
}

function Stop({ job, act }: { job: HealJob; act: Act }) {
  const [why, setWhy] = useState('')
  return (
    <ConfirmButton
      label="Stop for good"
      title={`Stop "${job.title}"?`}
      confirm="Stop it"
      className={dangerButton}
      onConfirm={() => act(() => api.cancelHealJob(job.id, why.trim()), 'Stopped. Endpoints that had already changed stay changed.')}
    >
      <p>No other endpoint will start. Endpoints that have already changed stay changed, and one that is running it now will finish.</p>
      <label className="block pt-2 font-medium text-ink-2">
        Reason <span className="font-normal text-muted">(optional)</span>
        <input value={why} onChange={(e) => setWhy(e.target.value)} className={`${field} font-normal`} />
      </label>
    </ConfirmButton>
  )
}

const ended = (job: HealJob): string => {
  if (job.status === 'rejected') return `Rejected by ${job.approved_by}. Nothing was changed.`
  const counts = countOutcomes(changes(job))
  const said = counts.map(([o, n]) => `${formatNumber(n)} ${OUTCOME[o].toLowerCase()}`).join(', ')
  return `${job.status === 'cancelled' ? 'Stopped by a person. ' : ''}${capital(said)}.`
}

export function Finished({ job, canRun, act }: { job: HealJob; canRun: boolean; act: Act }) {
  const failed = job.status === 'completed' && job.tasks.some((t) => outcomeOf(t) === 'failed')
  return (
    <li data-testid="finished-fix">
      <details className="group py-3 text-sm">
        <summary className="flex cursor-pointer flex-wrap items-baseline gap-y-1">
          <span className="font-medium text-ink">{job.title}</span>
          <span className={`ml-auto ${failed ? 'text-critical' : 'text-ink-2'}`}>{ended(job)}</span>
          <span className="w-full pl-6 text-muted">
            {when(job.created_at)}, asked for by {job.requested_by}
            {job.approved_by && job.status !== 'rejected' && `, approved by ${job.approved_by}`}
          </span>
        </summary>
        <div className="mt-4 space-y-4">
          {job.approval_reason && <p className="text-ink-2">Reason given: {job.approval_reason}</p>}
          <Exceptions job={job} />
          {job.tasks[0] && <Command text={job.tasks[0].command_preview} />}
          <JobEndpoints job={job} />
          <div className="flex flex-wrap gap-2">
            <Record job={job} act={act} />
            {canRun && failed && <Retry job={job} act={act} />}
          </div>
        </div>
      </details>
    </li>
  )
}
