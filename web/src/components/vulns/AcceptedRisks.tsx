import { useEffect, useRef, useState } from 'react'
import { api } from '../../lib/api'
import type { VulnException, VulnFinding } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { button, field, primary, reason } from '../paths/PathDetail'

const day = (iso: string) => new Date(iso).toLocaleDateString('en-AU', { day: 'numeric', month: 'long', year: 'numeric' })

/** Asks for everything an auditor will want to know about a decision not to fix something. */
export function AcceptRisk({ finding: f, onDone, onClose }: { finding: VulnFinding; onDone: (message: string) => Promise<void>; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [everywhere, setEverywhere] = useState(false)
  const [why, setWhy] = useState('')
  const [protection, setProtection] = useState('')
  const [days, setDays] = useState(30)
  const [problem, setProblem] = useState('')
  useEffect(() => {
    dialog.current?.showModal()
  }, [])
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      const { exception } = await api.createVulnException({ cve_id: f.cve_id, device_id: everywhere ? undefined : f.device_id, reason: why.trim(), compensating_control: protection.trim(), ttl_days: days })
      await onDone(`Accepted the risk of ${f.cve_id} ${everywhere ? 'on every endpoint' : `on ${f.hostname}`} until ${day(exception.expires_at)}.`)
    } catch (err) {
      setProblem(reason(err))
    }
  }
  const label = 'block font-medium text-ink-2'
  return (
    <dialog ref={dialog} onClose={onClose} aria-label={`Accept the risk of ${f.cve_id}`} className="m-auto w-full max-w-lg rounded-lg border border-rule bg-surface p-6 text-left shadow-xl backdrop:bg-navy/40">
      <form onSubmit={(e) => void save(e)} className="space-y-5 text-sm">
        <div>
          <h3 className="text-base font-semibold text-ink">Accept the risk of {f.cve_id}</h3>
          <p className="mt-1 text-ink-2">It stops counting against {f.software_name} until the date you choose. Then it comes back, already overdue.</p>
          {(f.in_kev || f.artex_exploited) && <p className="mt-2 font-medium text-critical">Attackers are using this one.</p>}
        </div>
        <fieldset className="text-ink-2">
          <legend className="font-medium">Where</legend>
          <label className="mt-2 flex items-center gap-2"><input type="radio" name="where" checked={!everywhere} onChange={() => setEverywhere(false)} />Only {f.hostname}</label>
          <label className="mt-1.5 flex items-center gap-2"><input type="radio" name="where" checked={everywhere} onChange={() => setEverywhere(true)} />Every endpoint that has it</label>
        </fieldset>
        <label className={label}>
          Why it cannot be fixed yet
          <textarea required minLength={10} rows={2} value={why} onChange={(e) => setWhy(e.target.value)} className={`${field} font-normal`} />
        </label>
        <label className={label}>
          What protects you until then <span className="font-normal text-muted">(optional)</span>
          <input value={protection} onChange={(e) => setProtection(e.target.value)} className={`${field} font-normal`} />
        </label>
        <label className={label}>
          For how long
          <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={`${field} font-normal`}>
            {[7, 14, 30, 60, 90, 180].map((d) => <option key={d} value={d}>{d} days</option>)}
          </select>
        </label>
        {problem && <p role="alert" className="text-critical">{problem}</p>}
        <div className="flex justify-end gap-3">
          <button type="button" onClick={() => dialog.current?.close()} className={button}>Cancel</button>
          <button type="submit" className={primary}>Accept the risk</button>
        </div>
      </form>
    </dialog>
  )
}

export function AcceptedRisks({ items, hostname, canAccept, onStop }: { items: VulnException[]; hostname: (id: string) => string; canAccept: boolean; onStop: (ex: VulnException) => Promise<void> }) {
  if (items.length === 0) {
    return <p className="text-sm text-ink-2">None. To accept one, open it under All vulnerabilities. It always needs a reason and an end date.</p>
  }
  const live = items.filter((e) => !e.expired)
  const over = items.filter((e) => e.expired)
  return (
    <div className="space-y-8 text-sm">
      {[['Accepted now', live] as const, ['Ended, so these count again', over] as const].map(
        ([title, group]) =>
          group.length > 0 && (
            <section key={title}>
              <h3 className="text-base font-semibold text-ink">{title}</h3>
              <ul className="mt-3 panel-list">
                {group.map((ex) => (
                  <li key={ex.id} data-testid="accepted" className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 py-4">
                    <div className="min-w-0">
                      <p className="font-medium text-ink">
                        {ex.cve_id}, {ex.device_id ? `on ${hostname(ex.device_id)}` : 'on every endpoint'}{ex.software_name && `, in ${ex.software_name}`}
                      </p>
                      <p className="mt-0.5 text-ink-2">{ex.reason}</p>
                      {ex.compensating_control && <p className="text-ink-2">Protected by: {ex.compensating_control}</p>}
                      <p className="mt-0.5 text-muted">Accepted by {ex.approved_by} on {day(ex.created_at)}, until {day(ex.expires_at)}</p>
                    </div>
                    {canAccept && (
                      <ConfirmButton
                        label={ex.expired ? 'Remove' : 'Stop accepting'}
                        title={ex.expired ? 'Remove this from the list?' : `Stop accepting the risk of ${ex.cve_id}?`}
                        confirm={ex.expired ? 'Remove it' : 'Stop accepting'}
                        className={button}
                        onConfirm={() => onStop(ex)}
                      >
                        <p>{ex.expired ? 'The audit log keeps the decision.' : 'It counts again straight away, with the deadline it had before.'}</p>
                      </ConfirmButton>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          ),
      )}
    </div>
  )
}
