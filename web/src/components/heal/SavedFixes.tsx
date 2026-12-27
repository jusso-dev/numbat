import { api } from '../../lib/api'
import { whatItDoes, type FixRequest } from '../../lib/heal'
import type { BenchmarkFix, HealPolicy, MaintenanceWindow } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { button } from '../paths/PathDetail'
import type { Act } from './Rollouts'
import { dangerButton } from '../styles'

/** Fixes someone set up earlier, ready to check and ask for again. */
export function SavedFixes({
  fixes,
  settings,
  windows,
  canPlan,
  canManage,
  onUse,
  act,
}: {
  fixes: HealPolicy[]
  settings: BenchmarkFix[]
  windows: MaintenanceWindow[]
  canPlan: boolean
  canManage: boolean
  onUse: (fix: FixRequest) => void
  act: Act
}) {
  if (fixes.length === 0) {
    return <p className="text-sm text-ink-2">There are none yet. Check a new fix, then choose "Save it to use again".</p>
  }
  return (
    <ul className="panel-list text-sm">
      {fixes.map((f) => {
        const window = windows.find((w) => w.id === f.maintenance_window_id)
        const does = settings.find((s) => s.id === f.benchmark_fix_id)?.title ?? whatItDoes(f)
        return (
          <li key={f.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 py-4">
            <div className="min-w-0 flex-1 basis-72">
              <h2 className="font-medium text-ink">{f.name}</h2>
              {f.description && <p className="mt-0.5 text-ink-2">{f.description}</p>}
              <p className="mt-0.5 text-muted">
                {does !== f.name && `${does}. `}
                {window ? `Runs in: ${window.name}.` : 'Runs in the next maintenance window.'}
              </p>
            </div>
            <div className="flex gap-2">
              {canPlan && (
                <button type="button" aria-label={`Request this fix: ${f.name}`} onClick={() => onUse(f)} className={button}>Request this fix</button>
              )}
              {canManage && (
                <ConfirmButton
                  label="Delete"
                  title={`Delete "${f.name}"?`}
                  confirm="Delete it"
                  className={dangerButton}
                  onConfirm={() => act(() => api.deleteHealPolicy(f.id), `Deleted "${f.name}".`)}
                >
                  <p>Rollouts that were already asked for are not affected.</p>
                </ConfirmButton>
              )}
            </div>
          </li>
        )
      })}
    </ul>
  )
}
