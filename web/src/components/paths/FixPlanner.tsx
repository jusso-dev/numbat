import { useRef, useState } from 'react'
import { api, saveFile } from '../../lib/api'
import { plural } from '../../lib/format'
import type { AttackPathAnalysis, AttackPathChokePoint, AttackPathSimulation, Principal } from '../../lib/types'
import { button, primary, reason } from './PathDetail'
import { useCapped } from '../capped'
import { DownloadMenu } from '../DownloadMenu'

const EFFORT: Record<string, string> = { low: 'Quick', medium: 'Some work', high: 'A project' }

function effect(c: AttackPathChokePoint): string {
  if (c.paths_broken > 0) return `Breaks ${plural(c.paths_broken, 'path')}`
  return c.needed_by ? `Needed for ${plural(c.needed_by, 'path')}, with other fixes` : 'Makes paths harder'
}

/** Every fix, best first. Choosing some shows what they would achieve together. */
export function FixPlanner({ analysis, principal, onOpenAutoHeal }: { analysis: AttackPathAnalysis; principal: Principal; onOpenAutoHeal: () => void }) {
  const [chosen, setChosen] = useState<string[]>([])
  const [result, setResult] = useState<AttackPathSimulation | null>(null)
  const [notice, setNotice] = useState<{ text: string; planned: boolean } | null>(null)
  const [busy, setBusy] = useState(false)
  const latest = useRef(0)

  const attempt = async (work: () => Promise<void>) => {
    setBusy(true)
    setNotice(null)
    try {
      await work()
    } catch (e) {
      setNotice({ text: reason(e), planned: false })
    } finally {
      setBusy(false)
    }
  }
  const choose = (ids: string[]) => {
    setChosen(ids)
    const mine = ++latest.current
    if (ids.length === 0) {
      setResult(null)
      return
    }
    void attempt(async () => {
      const { simulation } = await api.simulateAttackPaths(ids)
      if (mine === latest.current) setResult(simulation) // an older answer can arrive after a newer one
    })
  }
  const automatic = analysis.choke_points.filter((c) => chosen.includes(c.id) && c.remediation.auto_heal_ready).length

  const [listed, more] = useCapped(analysis.choke_points, 10, Math.max(0, ...chosen.map((id) => analysis.choke_points.findIndex((c) => c.id === id) + 1)))

  return (
    <div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={busy} onClick={() => void attempt(async () => choose((await api.optimizeAttackPaths(5)).plan.selected_choke_point_ids))} className={button}>
          Choose the best five for me
        </button>
        {chosen.length > 0 && (
          <button type="button" onClick={() => choose([])} className="text-sm font-medium text-ink underline">
            Clear
          </button>
        )}
      </div>

      <div role="status" className="mt-4 rounded-lg border border-rule bg-surface px-5 py-4 text-sm text-ink-2">
        {!result ? (
          <p>Choose fixes to see how many attack paths they would close.</p>
        ) : (
          <>
            <p className="text-base font-medium text-ink">
              {result.selected_choke_point_ids.length === 1 ? 'This fix' : `These ${result.selected_choke_point_ids.length} fixes`} would close {result.paths_broken_count} of{' '}
              {plural(result.before.total_paths, 'path')}
            </p>
            <p className="mt-1">
              {result.after.critical_paths === 0
                ? 'No critical paths would be left.'
                : `${plural(result.after.critical_paths, 'critical path')} would be left, out of ${result.before.critical_paths} now.`}
            </p>
            <div className="mt-4 flex flex-wrap gap-3">
              {automatic > 0 && principal.permissions.includes('heal:plan') && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void attempt(async () => {
                      const res = await api.planAttackPathRemediations(chosen, true)
                      const manual = res.manual_actions.length
                      setNotice({
                        planned: res.created_jobs.length > 0,
                        text: `${plural(res.created_jobs.length, 'plan')} ready to review in Auto-Heal. Nothing has changed yet.${manual > 0 ? ` ${plural(manual, 'fix', 'fixes')} ${manual === 1 ? 'has' : 'have'} to be made by hand.` : ''}`,
                      })
                    })
                  }
                  className={primary}
                >
                  Plan {automatic === chosen.length ? '' : `${automatic} of them `}with Auto-Heal
                </button>
              )}
              {principal.permissions.includes('reports:export') && (
                <DownloadMenu
                  label="Download these fixes"
                  disabled={busy}
                  choices={[
                    { label: 'Change request', go: () => void attempt(async () => saveFile(await api.changeRequest(chosen))) },
                    { label: 'Azure DevOps (CSV)', go: () => void attempt(async () => saveFile(await api.workItems(chosen, 'ado'))) },
                    { label: 'Jira (CSV)', go: () => void attempt(async () => saveFile(await api.workItems(chosen, 'jira'))) },
                  ]}
                />
              )}
            </div>
          </>
        )}
        {notice && (
          <p className={`mt-3 ${notice.planned ? '' : 'text-critical'}`}>
            {notice.text}{' '}
            {notice.planned && (
              <button type="button" onClick={onOpenAutoHeal} className="font-medium text-accent hover:underline">
                Open Auto-Heal
              </button>
            )}
          </p>
        )}
      </div>

      <ul className="panel-list mt-4 text-sm">
        {listed.map((c) => (
          <li key={c.id}>
            <label className="grid cursor-pointer grid-cols-[1rem_1fr] items-start gap-x-3 gap-y-1 py-3 sm:grid-cols-[1rem_1fr_13rem_6rem]">
              <input
                type="checkbox"
                aria-label={c.title}
                className="mt-1"
                checked={chosen.includes(c.id)}
                onChange={(e) => choose(e.target.checked ? [...chosen, c.id] : chosen.filter((id) => id !== c.id))}
              />
              <span className="min-w-0">
                <span className="block font-medium text-ink">{c.title}</span>
                <span className="mt-0.5 block text-ink-2">{c.remediation.summary}</span>
              </span>
              <span className="col-start-2 text-ink-2 sm:col-start-3">{effect(c)}</span>
              <span className="col-start-2 text-muted sm:col-start-4">{EFFORT[c.effort_level ?? ''] ?? ''}</span>
            </label>
          </li>
        ))}
      </ul>
      {more}
    </div>
  )
}
