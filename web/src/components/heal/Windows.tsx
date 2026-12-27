import { useState } from 'react'
import { api } from '../../lib/api'
import { DAYS, hourName, when, windowTimes } from '../../lib/heal'
import type { MaintenanceWindow } from '../../lib/types'
import { ConfirmButton } from '../ConfirmButton'
import { button, field, primary, reason } from '../paths/PathDetail'
import { SectionCard } from '../ui'
import type { Act } from './Rollouts'
import { dangerButton } from '../styles'

const HERE = Intl.DateTimeFormat().resolvedOptions().timeZone
const AUSTRALIA = ['Sydney', 'Melbourne', 'Brisbane', 'Adelaide', 'Darwin', 'Perth', 'Hobart'].map((c) => `Australia/${c}`)
const ELSEWHERE = Intl.supportedValuesOf('timeZone').filter((z) => !AUSTRALIA.includes(z))

type Draft = Pick<MaintenanceWindow, 'name' | 'timezone' | 'days' | 'start_hour' | 'end_hour' | 'enabled'> & { id?: string }

const isOpen = (w: MaintenanceWindow) =>
  !w.enabled ? 'Turned off' : w.active_now ? 'Open now' : w.next_open_at ? `Opens ${when(w.next_open_at)}` : 'Never opens'

function WindowForm({ start, onSave, onCancel }: { start: Draft; onSave: (w: Draft) => Promise<void>; onCancel: () => void }) {
  const [w, setW] = useState(start)
  const [problem, setProblem] = useState('')
  const set = (part: Partial<Draft>) => setW({ ...w, ...part })
  const hour = (label: string, key: 'start_hour' | 'end_hour') => (
    <label className="font-medium text-ink-2">
      {label}
      <select value={w[key]} onChange={(e) => set({ [key]: Number(e.target.value) })} className={`${field} font-normal`}>
        {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{hourName(h)}</option>)}
      </select>
    </label>
  )
  return (
    <form
      className="space-y-4 rounded-md bg-paper p-4 text-sm"
      onSubmit={(e) => {
        e.preventDefault()
        if (w.days.length === 0) return setProblem('Choose at least one day.')
        onSave(w).catch((err: unknown) => setProblem(reason(err)))
      }}
    >
      <label className="block font-medium text-ink-2">
        Name
        <input required autoFocus value={w.name} onChange={(e) => set({ name: e.target.value })} placeholder="Tuesday and Thursday nights" className={`${field} font-normal`} />
      </label>
      <fieldset>
        <legend className="font-medium text-ink-2">Opens on</legend>
        <div className="mt-2 flex flex-wrap gap-x-5 gap-y-2 text-ink-2">
          {DAYS.map((d) => (
            <label key={d} className="flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={w.days.includes(d)}
                onChange={(e) => set({ days: DAYS.filter((x) => (x === d ? e.target.checked : w.days.includes(x))) })}
              />
              {d}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-[8rem_8rem_1fr]">
        {hour('From', 'start_hour')}
        {hour('To', 'end_hour')}
        <label className="font-medium text-ink-2">
          Time zone
          <select value={w.timezone} onChange={(e) => set({ timezone: e.target.value })} className={`${field} font-normal`}>
            <optgroup label="Australia">
              {AUSTRALIA.map((z) => <option key={z} value={z}>{z.split('/')[1]}</option>)}
            </optgroup>
            <optgroup label="Everywhere else">
              <option value="UTC">UTC</option>
              {ELSEWHERE.filter((z) => z !== 'UTC').map((z) => <option key={z} value={z}>{z.replace(/_/g, ' ')}</option>)}
            </optgroup>
          </select>
        </label>
      </div>
      {w.days.length > 0 && <p className="text-ink-2">Open {windowTimes(w).replace(/^Every/, 'every')}.</p>}
      {problem && <p role="alert" className="text-critical">{problem}</p>}
      <div className="flex gap-2">
        <button type="submit" className={primary}>Save</button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
      </div>
    </form>
  )
}

/** When approved fixes are allowed to run. */
export function Windows({ windows, canManage, act, reload }: { windows: MaintenanceWindow[]; canManage: boolean; act: Act; reload: () => Promise<void> }) {
  const [editing, setEditing] = useState<string | null>(null)
  const save = async (w: Draft) => {
    await api.saveMaintenanceWindow(w)
    setEditing(null)
    await reload()
  }
  const fresh: Draft = { name: '', timezone: HERE, days: [], start_hour: 22, end_hour: 5, enabled: true }
  return (
    <SectionCard
      title="Maintenance windows"
      action={canManage && editing === null && <button type="button" onClick={() => setEditing('new')} className={button}>Add a window</button>}
    >
      {editing === 'new' && <div className="mb-5"><WindowForm start={fresh} onSave={save} onCancel={() => setEditing(null)} /></div>}
      {windows.length === 0 && editing === null && (
        <p className="text-sm text-ink-2">There are none, so an approved fix runs as soon as each endpoint checks in.</p>
      )}
      <ul className="divide-y divide-rule text-sm">
        {windows.map((w) =>
          editing === w.id ? (
            <li key={w.id} className="py-3"><WindowForm start={w} onSave={save} onCancel={() => setEditing(null)} /></li>
          ) : (
            <li key={w.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 py-4 first:pt-0 last:pb-0">
              <div>
                <h3 className="font-medium text-ink">{w.name}</h3>
                <p className="mt-0.5 text-ink-2">{windowTimes(w)}</p>
                <p className="mt-0.5 text-muted">{isOpen(w)}</p>
              </div>
              {canManage && (
                <div className="flex flex-wrap gap-2">
                  <button type="button" aria-label={`Change ${w.name}`} onClick={() => setEditing(w.id)} className={button}>Change</button>
                  <button
                    type="button"
                    aria-label={`Turn ${w.enabled ? 'off' : 'on'} ${w.name}`}
                    onClick={() => void act(() => api.saveMaintenanceWindow({ ...w, enabled: !w.enabled }), `Turned ${w.enabled ? 'off' : 'on'} "${w.name}".`)}
                    className={button}
                  >
                    Turn {w.enabled ? 'off' : 'on'}
                  </button>
                  <ConfirmButton
                    label="Delete"
                    title={`Delete "${w.name}"?`}
                    confirm="Delete it"
                    className={dangerButton}
                    onConfirm={() => act(() => api.deleteMaintenanceWindow(w.id), `Deleted "${w.name}".`)}
                  >
                    <p>
                      {windows.length === 1
                        ? 'This is the only window. Without one, an approved fix runs as soon as each endpoint checks in.'
                        : 'Fixes will no longer run at this time.'}
                    </p>
                  </ConfirmButton>
                </div>
              )}
            </li>
          ),
        )}
      </ul>
    </SectionCard>
  )
}
