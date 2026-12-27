import { Fragment, useState } from 'react'
import { api } from '../lib/api'
import { formatDate } from '../lib/format'
import type { E8Requirement, EssentialEightStrategyScore } from '../lib/types'
import { StatusBadge } from './ui'
import { inputStyle, primary } from './styles'
import { OpenButton } from './OpenButton'
import { scrollable } from '../lib/scrollable'

/** The highest level that is met, or what stops the first one. */
function result(row: EssentialEightStrategyScore): { text: string; tone: 'green' | 'red' | 'slate' } {
  const levels = row.levels ?? []
  const first = levels.findIndex((l) => l !== 'met')
  if (first !== 0) return { text: `Level ${first < 0 ? levels.length : first} met`, tone: 'green' }
  return levels[0] === 'gap' ? { text: 'Level 1 not met', tone: 'red' } : { text: 'No evidence for Level 1', tone: 'slate' }
}

/** Numbat cannot see it, and nobody has said. */
const nobodyKnows = (r: E8Requirement) => r.status === 'not_assessed' && r.source === 'Needs attestation' && !r.attestation

function requirementBadge(r: E8Requirement) {
  if (r.status === 'pass') return <StatusBadge tone="green">Met</StatusBadge>
  if (r.status === 'not_assessed') return <StatusBadge tone="slate">No evidence</StatusBadge>
  return <StatusBadge tone="red">Not met</StatusBadge>
}

export function EssentialEightMatrix({
  strategies,
  canAttest,
  onAttested,
  renderActions,
}: {
  strategies: EssentialEightStrategyScore[]
  canAttest: boolean
  onAttested: () => Promise<void>
  renderActions: (row: EssentialEightStrategyScore) => React.ReactNode
}) {
  const [open, setOpen] = useState<string | null>(null)

  return (
    <div ref={scrollable('Essential Eight')} className="relative overflow-x-auto">
      <table className="data-table lg:min-w-[52rem]">
        <thead>
          <tr>
            <th>Strategy</th>
            <th>Result</th>
            <th>Evidence</th>
            <th>Next step</th>
          </tr>
        </thead>
        <tbody>
          {strategies.map((row) => {
            const expanded = open === row.code
            return (
              <Fragment key={row.code}>
                <tr>
                  <td className="w-52">
                    <OpenButton open={expanded} onClick={() => setOpen(expanded ? null : row.code)} label={row.name}>{row.name}</OpenButton>
                  </td>
                  <td>
                    <StatusBadge tone={result(row).tone}>{result(row).text}</StatusBadge>
                  </td>
                  <td className="max-w-md text-ink-2">{row.evidence_summary}</td>
                  <td className="max-w-sm">
                    <div className="text-ink-2">{row.next_action}</div>
                    {!row.ml3_met && renderActions(row)}
                  </td>
                </tr>
                {expanded && (
                  <tr>
                    <td colSpan={4} className="bg-paper">
                      <StrategyRequirements row={row} canAttest={canAttest} onAttested={onAttested} />
                    </td>
                  </tr>
                )}
              </Fragment>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function StrategyRequirements({
  row,
  canAttest,
  onAttested,
}: {
  row: EssentialEightStrategyScore
  canAttest: boolean
  onAttested: () => Promise<void>
}) {
  const [selected, setSelected] = useState<string[]>([])
  const toggle = (id: string) =>
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))

  return (
    <div className="space-y-4">
      {(row.requirements ?? []).some(nobodyKnows) && (
        <p className="text-sm text-ink-2">Numbat cannot check the ones with no evidence. Someone who knows has to attest to them.</p>
      )}
      {[1, 2, 3].map((level) => {
        const added = (row.requirements ?? []).filter((r) => r.from_level === level)
        if (added.length === 0) return null
        const attestable = added.filter((r) => r.source === 'Needs attestation').map((r) => r.control)
        const allChosen = attestable.length > 0 && attestable.every((id) => selected.includes(id))
        return (
          <section key={level} aria-label={`Maturity Level ${level}`}>
            <div className="mb-1.5 flex items-center justify-between">
              <h4 className="text-sm font-semibold text-ink">
                {level === 1 ? 'Maturity Level 1' : `Added at Maturity Level ${level}`}
              </h4>
              {canAttest && attestable.length > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    setSelected((prev) =>
                      allChosen
                        ? prev.filter((id) => !attestable.includes(id))
                        : [...new Set([...prev, ...attestable])],
                    )
                  }
                  className="text-sm font-semibold text-accent hover:underline"
                >
                  {allChosen ? 'Clear' : `Select all ${attestable.length} that need attestation`}
                </button>
              )}
            </div>
            <ul className="divide-y divide-rule bg-surface">
              {added.map((r) => {
                const selectable = canAttest && r.source !== 'Live evidence'
                return (
                  <li key={r.control} className="flex items-start gap-3 px-3 py-2.5">
                    {canAttest && (
                      <input
                        type="checkbox"
                        aria-label={`Attest to ${r.control}`}
                        className="mt-0.5"
                        disabled={!selectable}
                        checked={selected.includes(r.control)}
                        onChange={() => toggle(r.control)}
                      />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-medium text-ink">
                        {r.statement}
                        {r.control.startsWith('ISM-') && (
                          <span className="ml-1.5 font-mono font-normal text-muted">{r.control}</span>
                        )}
                      </div>
                      {!nobodyKnows(r) && <div className="mt-0.5 text-sm text-muted">{r.evidence}</div>}
                      {r.attestation && (
                        <div className="mt-0.5 text-sm text-muted">
                          Review by {formatDate(r.attestation.expires_at)}
                          {r.attestation.evidence_ref && `. Evidence: ${r.attestation.evidence_ref}`}
                        </div>
                      )}
                    </div>
                    {requirementBadge(r)}
                  </li>
                )
              })}
            </ul>
          </section>
        )
      })}
      {selected.length > 0 && (
        <AttestationForm
          controls={selected}
          onSaved={async () => {
            setSelected([])
            await onAttested()
          }}
        />
      )}
    </div>
  )
}

const MIN_STATEMENT = 20

function AttestationForm({ controls, onSaved }: { controls: string[]; onSaved: () => Promise<void> }) {
  const [outcome, setOutcome] = useState('met')
  const [statement, setStatement] = useState('')
  const [evidenceRef, setEvidenceRef] = useState('')
  const [validDays, setValidDays] = useState(365)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const field = `mt-1 w-full ${inputStyle}`
  const tooShort = statement.trim().length < MIN_STATEMENT

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    try {
      await api.attest({ controls, outcome, statement: statement.trim(), evidence_ref: evidenceRef.trim(), valid_days: validDays })
      await onSaved()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The attestation could not be saved')
      setSaving(false)
    }
  }

  return (
    <form onSubmit={(e) => void save(e)} className="bg-surface p-4">
      <h4 className="text-sm font-semibold text-ink">
        Attest to {controls.length === 1 ? controls[0] : `${controls.length} requirements`}
      </h4>
      <p className="mt-0.5 text-sm text-muted">
        Your name, the date and this statement go in the audit log and in every compliance report.
      </p>
      <div className="mt-2 grid gap-3 md:grid-cols-4">
        <label className="text-sm font-medium text-ink-2">
          Result
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)} className={field}>
            <option value="met">Met</option>
            <option value="not_met">Not met</option>
            <option value="not_applicable">Does not apply here</option>
          </select>
        </label>
        <label className="text-sm font-medium text-ink-2 md:col-span-2">
          How you know
          <input
            value={statement}
            onChange={(e) => setStatement(e.target.value)}
            placeholder="What was checked, when and by whom"
            className={field}
          />
        </label>
        <label className="text-sm font-medium text-ink-2">
          Evidence reference (optional)
          <input value={evidenceRef} onChange={(e) => setEvidenceRef(e.target.value)} placeholder="Ticket or document" className={field} />
        </label>
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <label className="text-sm font-medium text-ink-2">
          Review again in{' '}
          <select
            value={validDays}
            onChange={(e) => setValidDays(Number(e.target.value))}
            className={inputStyle}
          >
            <option value={90}>3 months</option>
            <option value={180}>6 months</option>
            <option value={365}>12 months</option>
          </select>
        </label>
        <button
          type="submit"
          disabled={saving || tooShort}
          className={primary}
        >
          Save attestation
        </button>
        {tooShort && <span className="text-sm text-muted">Say how you know, in at least {MIN_STATEMENT} characters.</span>}
        {error && (
          <span role="alert" className="text-sm text-critical">
            {error}
          </span>
        )}
      </div>
    </form>
  )
}
