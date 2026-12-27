import { ArrowRight } from 'lucide-react'
import { useState } from 'react'
import { api, saveFile } from '../../lib/api'
import type { AttackPathAssignment, AttackPathRemediation, DiscoveredAttackPath, Principal } from '../../lib/types'
import { CopyButton } from '../Copyable'
import { button, field, primary } from '../styles'
import { scrollable } from '../../lib/scrollable'

export { button, field, primary }
export const reason = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong. Try again.')

export const STATUS: Record<AttackPathAssignment['status'], string> = {
  open: 'Not started',
  investigating: 'Looking into it',
  remediating: 'Fixing it',
  verified: 'Checked',
}

/** The path as a chain, from where the attacker starts to what they reach. */
function Chain({ path }: { path: DiscoveredAttackPath }) {
  return (
    <ol aria-label="From start to end" className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-stretch">
      {path.nodes.map((n, i) => (
        <li key={n.id} className="flex flex-col items-start gap-2 sm:flex-row sm:items-center">
          {i > 0 && <ArrowRight aria-hidden className="ml-4 h-4 w-4 shrink-0 rotate-90 text-muted sm:ml-0 sm:rotate-0" />}
          <div className={`max-w-56 rounded-md border px-3 py-2 ${i === path.nodes.length - 1 ? 'border-navy bg-navy text-on-navy' : 'border-rule-strong bg-surface text-ink'}`}>
            <p className="break-words text-sm font-medium">{n.label}</p>
            {n.sublabel && <p className={`mt-0.5 break-words text-xs ${i === path.nodes.length - 1 ? 'text-on-navy-2' : 'text-muted'}`}>{n.sublabel}</p>}
          </div>
        </li>
      ))}
    </ol>
  )
}

function Fixes({ fixes, canPlan, onPlan }: { fixes: AttackPathRemediation[]; canPlan: boolean; onPlan: (fix: AttackPathRemediation) => void }) {
  return (
    <ul className="mt-2 divide-y divide-rule border-y border-rule">
      {fixes.map((f) => (
        <li key={f.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 py-3">
          <div className="min-w-0 flex-1 basis-72">
            <p className="font-medium text-ink">{f.title}</p>
            <p className="mt-0.5 text-ink-2">{f.summary}</p>
          </div>
          {f.auto_heal_ready && canPlan && (
            <button type="button" onClick={() => onPlan(f)} className={button}>
              Fix with Auto-Heal
            </button>
          )}
        </li>
      ))}
    </ul>
  )
}

/** Everything about one attack path, and what can be done about it. */
export function PathDetail({
  path,
  principal,
  assignment,
  onPlan,
  onChanged,
}: {
  path: DiscoveredAttackPath
  principal: Principal
  assignment?: AttackPathAssignment
  onPlan: (fix: AttackPathRemediation) => void
  onChanged: () => Promise<void>
}) {
  const [form, setForm] = useState<'' | 'assign' | 'accept'>('')
  const [problem, setProblem] = useState('')
  const canChange = principal.permissions.includes('devices:write')
  const canPlan = principal.permissions.includes('heal:plan')
  const enough = path.break_the_chain.filter((f) => f.breaks)
  const together = path.break_the_chain.filter((f) => !f.breaks && path.needs_all?.includes(f.id))
  const others = path.break_the_chain.filter((f) => !f.breaks && !path.needs_all?.includes(f.id))

  const attempt = async (work: () => Promise<void>) => {
    setProblem('')
    try {
      await work()
    } catch (e) {
      setProblem(reason(e))
    }
  }

  return (
    <div className="space-y-6 pb-6 pt-2 text-sm text-ink-2">
      <p>
        {path.likelihood} {path.business_risk}
      </p>

      <Chain path={path} />

      <div>
        <h4 className="font-semibold text-ink">How it could happen</h4>
        <ol className="mt-2 list-decimal space-y-1 pl-5">
          {path.steps.map((s) => (
            <li key={s} className="break-words">{s}</li>
          ))}
        </ol>
      </div>

      {enough.length > 0 && (
        <div>
          <h4 className="font-semibold text-ink">{enough.length === 1 ? 'This breaks it' : 'Any one of these breaks it'}</h4>
          <Fixes fixes={enough} canPlan={canPlan} onPlan={onPlan} />
        </div>
      )}
      {together.length > 0 && (
        <div>
          <h4 className="font-semibold text-ink">{enough.length > 0 ? 'So do these, together' : 'It takes all of these to break it'}</h4>
          <Fixes fixes={together} canPlan={canPlan} onPlan={onPlan} />
        </div>
      )}
      {others.length > 0 && (
        <div>
          <h4 className="font-semibold text-ink">These make it harder, but do not break it</h4>
          <Fixes fixes={others} canPlan={canPlan} onPlan={onPlan} />
        </div>
      )}

      {assignment && (
        <p>
          {assignment.owner_email} is responsible. {STATUS[assignment.status]}.{' '}
          <span className={assignment.overdue ? 'font-medium text-critical' : ''}>
            {assignment.overdue ? 'It was due on' : 'Due on'} {new Date(assignment.due_at).toLocaleDateString('en-AU', { day: 'numeric', month: 'long' })}.
          </span>
          {assignment.notes && ` ${assignment.notes}`}
        </p>
      )}

      {form === '' && (
        <div className="flex flex-wrap gap-3">
          {canChange && (
            <button type="button" onClick={() => setForm('assign')} className={button}>
              {assignment ? 'Change who is responsible' : 'Make someone responsible'}
            </button>
          )}
          {principal.permissions.includes('risk:accept') && (
            <button type="button" onClick={() => setForm('accept')} className={button}>
              Accept the risk for now
            </button>
          )}
          {principal.permissions.includes('reports:export') && (
            <button type="button" onClick={() => void attempt(async () => saveFile(await api.pathRunbook(path.id)))} className={button}>
              Download as a runbook
            </button>
          )}
        </div>
      )}
      {form === 'assign' && (
        <AssignForm
          path={path}
          assignment={assignment}
          me={principal.email}
          onCancel={() => setForm('')}
          onDone={() => attempt(async () => { await onChanged(); setForm('') })}
          onProblem={setProblem}
        />
      )}
      {form === 'accept' && <AcceptForm path={path} onCancel={() => setForm('')} onDone={() => attempt(onChanged)} onProblem={setProblem} />}
      {problem && <p role="alert" className="text-critical">{problem}</p>}

      <details className="text-ink-2">
        <summary className="cursor-pointer text-ink">For analysts</summary>
        <div className="mt-3 space-y-3">
          <ul className="space-y-1">
            {path.edges.map((e) => (
              <li key={`${e.from}${e.to}`} className="break-words">
                <a href={`https://attack.mitre.org/techniques/${e.technique_id.replace('.', '/')}/`} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                  {e.technique_id} {e.technique_name}
                </a>
                {e.evidence && `. ${e.evidence}`}
              </li>
            ))}
          </ul>
          <div>
            <div className="flex items-center justify-between gap-3">
              <p>A query to look for this in Defender or Sentinel</p>
              <CopyButton text={path.defender_kql} label="Copy the query" />
            </div>
            <pre ref={scrollable('Hunting query')} className="mt-1 overflow-x-auto rounded-md bg-paper-2 p-3 font-mono text-xs text-ink">{path.defender_kql}</pre>
          </div>
          <p className="text-xs text-muted">{path.id}</p>
        </div>
      </details>
    </div>
  )
}

function AssignForm({ path, assignment, me, onCancel, onDone, onProblem }: {
  path: DiscoveredAttackPath
  assignment?: AttackPathAssignment
  me: string
  onCancel: () => void
  onDone: () => Promise<void>
  onProblem: (text: string) => void
}) {
  const [owner, setOwner] = useState(assignment?.owner_email ?? me)
  const [status, setStatus] = useState(assignment?.status ?? 'open')
  const [days, setDays] = useState(7)
  const [notes, setNotes] = useState(assignment?.notes ?? '')
  const run = (work: Promise<unknown>) => work.then(onDone).catch((e: unknown) => onProblem(reason(e)))
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void run(api.saveAttackPathAssignment({ path_id: path.id, owner_email: owner.trim(), status, sla_days: days, notes: notes.trim() }))
      }}
      className="max-w-2xl space-y-4 rounded-lg border border-rule bg-paper p-4"
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="font-medium text-ink">
          Who is responsible?
          <input type="email" required value={owner} onChange={(e) => setOwner(e.target.value)} className={`${field} font-normal`} />
        </label>
        <label className="font-medium text-ink">
          How far along are they?
          <select value={status} onChange={(e) => setStatus(e.target.value as AttackPathAssignment['status'])} className={`${field} font-normal`}>
            {(Object.keys(STATUS) as Array<keyof typeof STATUS>).map((s) => (
              <option key={s} value={s}>{STATUS[s]}</option>
            ))}
          </select>
        </label>
        <label className="font-medium text-ink">
          Due in
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={`${field} font-normal`}>
            {[2, 7, 14, 30].map((d) => (
              <option key={d} value={d}>{d} days</option>
            ))}
          </select>
        </label>
        <label className="font-medium text-ink">
          Notes
          <input value={notes} onChange={(e) => setNotes(e.target.value)} className={`${field} font-normal`} />
        </label>
      </div>
      <div className="flex flex-wrap gap-3">
        <button type="submit" className={primary}>Save</button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
        {assignment && (
          <button type="button" onClick={() => void run(api.deleteAttackPathAssignment(path.id))} className={button}>
            Remove
          </button>
        )}
      </div>
    </form>
  )
}

function AcceptForm({ path, onCancel, onDone, onProblem }: { path: DiscoveredAttackPath; onCancel: () => void; onDone: () => Promise<void>; onProblem: (text: string) => void }) {
  const [why, setWhy] = useState('')
  const [instead, setInstead] = useState('')
  const [days, setDays] = useState(30)
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        api
          .createAttackPathSuppression({ path_id: path.id, path_title: path.title, reason: why.trim(), compensating_control: instead.trim(), ttl_days: days })
          .then(onDone)
          .catch((err: unknown) => onProblem(reason(err)))
      }}
      className="max-w-2xl space-y-4 rounded-lg border border-rule bg-paper p-4"
    >
      <p>The path stops counting until the date you choose, and then comes back. Your name and reason go in the audit log.</p>
      <label className="block font-medium text-ink">
        Why is it acceptable?
        <input required value={why} onChange={(e) => setWhy(e.target.value)} className={`${field} font-normal`} />
      </label>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="font-medium text-ink">
          What protects you instead?
          <input value={instead} onChange={(e) => setInstead(e.target.value)} className={`${field} font-normal`} />
        </label>
        <label className="font-medium text-ink">
          For how long?
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={`${field} font-normal`}>
            {[7, 30, 90].map((d) => (
              <option key={d} value={d}>{d} days</option>
            ))}
          </select>
        </label>
      </div>
      <div className="flex gap-3">
        <button type="submit" className={primary}>Accept the risk</button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
      </div>
    </form>
  )
}
