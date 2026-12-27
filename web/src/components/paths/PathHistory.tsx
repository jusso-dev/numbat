import { useState } from 'react'
import { api, formatShortDate } from '../../lib/api'
import { plural } from '../../lib/format'
import type { AttackPathScanRecord, AttackPathSuppression, DiscoveredAttackPath, Principal } from '../../lib/types'
import { button, reason } from './PathDetail'
import { scrollable } from '../../lib/scrollable'

/** What changed at each check, newest first, and the paths people have accepted for now. */
export function PathHistory({
  history,
  accepted,
  paths,
  principal,
  onChanged,
}: {
  history: AttackPathScanRecord[]
  accepted: AttackPathSuppression[]
  paths: DiscoveredAttackPath[]
  principal: Principal
  onChanged: () => Promise<void>
}) {
  const [problem, setProblem] = useState('')
  const title = new Map(paths.map((p) => [p.id, p.title]))
  const active = accepted.filter((a) => !a.expired)
  const changes = (i: number) => {
    const before = history[i + 1]
    if (!before) return null
    const old = new Set(before.path_ids ?? [])
    const now = new Set(history[i].path_ids ?? [])
    return { added: [...now].filter((id) => !old.has(id)), closed: [...old].filter((id) => !now.has(id)) }
  }

  return (
    <div className="space-y-10 text-sm text-ink-2">
      <section>
        <h3 className="text-base font-semibold text-ink">Checks</h3>
        <p className="mt-1 text-ink-2">Numbat checks every day, and whenever someone asks.</p>
        {history.length === 0 ? (
          <p className="mt-4">There have been none yet.</p>
        ) : (
          <div ref={scrollable('Earlier checks')} className="mt-4 panel relative overflow-x-auto">
            <table className="data-table lg:min-w-[40rem]">
              <thead>
                <tr>
                  {['When', 'Paths', 'Critical', 'What changed'].map((h) => (
                    <th key={h} scope="col">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {history.map((h, i) => {
                  const c = changes(i)
                  return (
                    <tr key={h.id}>
                      <td className="whitespace-nowrap text-ink">{formatShortDate(h.created_at)}</td>
                      <td data-label="Paths" className="tabular-nums">{h.total_paths}</td>
                      <td data-label="Critical" className="tabular-nums">{h.critical_paths}</td>
                      <td data-label="Changes">
                        {!c ? 'The first check kept' : c.added.length + c.closed.length === 0 ? 'Nothing' : (
                          <details>
                            <summary className="cursor-pointer">
                              {[c.added.length && plural(c.added.length, 'new path'), c.closed.length && `${plural(c.closed.length, 'path')} closed`].filter(Boolean).join(', ')}
                            </summary>
                            <ul className="mt-2 space-y-1">
                              {c.added.map((id) => <li key={id}>New: {title.get(id) ?? id}</li>)}
                              {c.closed.map((id) => <li key={id}>Closed: {title.get(id) ?? id}</li>)}
                            </ul>
                          </details>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section>
        <h3 className="text-base font-semibold text-ink">Accepted for now</h3>
        {active.length === 0 ? (
          <p className="mt-2 text-ink-2">Nobody has accepted the risk of an attack path.</p>
        ) : (
          <ul className="mt-4 panel-list">
            {active.map((a) => (
              <li key={a.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 py-3">
                <div className="min-w-0">
                  <p className="font-medium text-ink">{a.path_title || a.path_id}</p>
                  <p className="mt-0.5">
                    {a.reason}
                    {a.compensating_control && `. Protected by: ${a.compensating_control}`}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">
                    Accepted by {a.approved_by} until {new Date(a.expires_at).toLocaleDateString('en-AU', { day: 'numeric', month: 'long', year: 'numeric' })}
                  </p>
                </div>
                {principal.permissions.includes('risk:accept') && (
                  <button
                    type="button"
                    onClick={() => {
                      setProblem('')
                      api.deleteAttackPathSuppression(a.id).then(onChanged).catch((e: unknown) => setProblem(reason(e)))
                    }}
                    className={button}
                  >
                    Stop accepting it
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {problem && <p role="alert" className="mt-3 text-critical">{problem}</p>}
      </section>
    </div>
  )
}
