import { useCallback, useEffect, useState } from 'react'
import { Copyable } from '../components/Copyable'
import { button, field, primary, reason } from '../components/paths/PathDetail'
import { TargetCard } from '../components/scans/TargetCard'
import { api } from '../lib/api'
import { KINDS, KIND_ORDER, REPEATS, countProblems, targetsOf, type ScanKind, type Target } from '../lib/scans'
import type { Principal, ScanRun, ScanSchedule } from '../lib/types'
import { PageActions } from '../components/PageActions'
import { Loading } from '../components/Loading'

export function ScannersPage({ principal, onInspectAttackPaths }: { principal: Principal; onInspectAttackPaths?: (query?: string) => void }) {
  const [data, setData] = useState<{ scans: ScanRun[]; schedules: ScanSchedule[] } | null>(null)
  const [busy, setBusy] = useState('')
  const [message, setMessage] = useState('')
  const [problem, setProblem] = useState('')
  const [adding, setAdding] = useState(false)
  const canRun = principal.permissions.includes('scans:run')

  const load = useCallback(async () => {
    const [scans, schedules] = await Promise.all([api.scans(), api.scanSchedules()])
    setData({ scans: scans.scans, schedules: schedules.schedules })
  }, [])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(reason(e)))
  }, [load])

  const attempt = async (work: () => Promise<string>) => {
    setMessage('')
    setProblem('')
    try {
      setMessage(await work())
      await load()
      return true
    } catch (e) {
      setProblem(reason(e))
      return false
    }
  }
  const scan = async (kind: ScanKind, target: string, hours = 0) => {
    setBusy(target)
    const ok = await attempt(async () => {
      const { scan: run } = await api.runScan(kind, target)
      if (hours > 0) await api.saveScanSchedule({ scan_type: kind, target: run.target, interval_hours: hours, enabled: true })
      const found = countProblems(run.findings)
      return `Scanned ${run.target}. ${found ? `Found ${found}.` : 'No problems found.'}`
    })
    setBusy('')
    return ok
  }
  const repeat = (t: Target, hours: number) =>
    void attempt(async () => {
      if (hours === 0) {
        if (t.schedule) await api.deleteScanSchedule(t.schedule.id)
        return `${t.target} is only scanned when someone asks.`
      }
      await api.saveScanSchedule({ id: t.schedule?.id, scan_type: t.kind, target: t.target, interval_hours: hours, enabled: true })
      return `Saved. ${t.target} is scanned again on its own.`
    })
  const forget = async (t: Target) => {
    await attempt(async () => {
      if (t.schedule) await api.deleteScanSchedule(t.schedule.id)
      if (t.run) await api.forgetScans(t.kind, t.target)
      return `Removed ${t.target}.`
    })
  }

  if (!data) return problem ? <p role="alert" className="text-sm text-critical">{problem}</p> : <Loading />
  const targets = targetsOf(data.scans, data.schedules)

  return (
    <div className="space-y-8">
      <div className="space-y-5 empty:hidden">
        {canRun && !adding && (
          <PageActions>
            <button type="button" onClick={() => setAdding(true)} className={primary}>New scan</button>
          </PageActions>
        )}
        {adding && <NewScan busy={busy !== ''} onScan={async (kind, target, hours) => { if (await scan(kind, target, hours)) setAdding(false) }} onCancel={() => setAdding(false)} />}
        <div aria-live="polite" className="text-sm">
          {message && <p className="text-good">{message}</p>}
          {problem && <p role="alert" className="text-critical">{problem}</p>}
        </div>
      </div>

      {targets.length === 0 && !adding && <p className="text-sm text-ink-2">Nothing has been scanned yet.</p>}
      {KIND_ORDER.map((kind) => {
        const mine = targets.filter((t) => t.kind === kind)
        if (mine.length === 0) return null
        return (
          <section key={kind}>
            <h2 className="text-base font-semibold text-ink">{KINDS[kind].title}</h2>
            <ul className="panel-list mt-3">
              {mine.map((t) => (
                <TargetCard key={t.target} t={t} canRun={canRun} busy={busy === t.target} onScan={(k, target) => void scan(k, target)} onRepeat={repeat} onForget={forget} onOpenPaths={onInspectAttackPaths} />
              ))}
            </ul>
          </section>
        )
      })}
    </div>
  )
}

function NewScan({ busy, onScan, onCancel }: { busy: boolean; onScan: (kind: ScanKind, target: string, hours: number) => Promise<void>; onCancel: () => void }) {
  const [kind, setKind] = useState<ScanKind>('external')
  const [target, setTarget] = useState('')
  const [hours, setHours] = useState(24 * 7)
  const k = KINDS[kind]
  return (
    <form
      className="space-y-5 panel p-5 text-sm"
      onSubmit={(e) => {
        e.preventDefault()
        void onScan(kind, target.trim(), hours)
      }}
    >
      <fieldset>
        <legend className="font-medium text-ink-2">What to scan</legend>
        <div className="mt-2 flex flex-wrap gap-x-6 gap-y-2 text-ink-2">
          {KIND_ORDER.map((id) => (
            <label key={id} className="flex items-center gap-2">
              <input type="radio" name="kind" checked={kind === id} onChange={() => setKind(id)} />
              {KINDS[id].what}
            </label>
          ))}
        </div>
        <p className="mt-2 text-muted">{k.checks}</p>
      </fieldset>
      <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
        <label className="font-medium text-ink-2">
          {k.label}
          <input required autoFocus value={target} onChange={(e) => setTarget(e.target.value)} placeholder={k.example} className={`${field} font-normal`} />
        </label>
        <label className="font-medium text-ink-2">
          Repeat
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} className={`${field} font-normal`}>
            {REPEATS.map(([h, label]) => <option key={h} value={h}>{label}</option>)}
          </select>
        </label>
      </div>
      {kind === 'lan' && (
        <details>
          <summary className="w-fit cursor-pointer text-ink-2 hover:text-ink">This server cannot reach that network</summary>
          <div className="mt-3 space-y-3">
            <p className="text-ink-2">
              Run the collector on a machine that can. It needs an API token with the Collector role, which you make in Settings under Access.
            </p>
            <Copyable label="On that machine, with the token in NUMBAT_API_TOKEN" text={`numbat-scanner --type lan --target ${target.trim() || k.example} --collector-name head-office --server ${window.location.origin}`} />
          </div>
        </details>
      )}
      <p className="text-ink-2">Only scan what you own, or have permission to test.</p>
      <div className="flex gap-2">
        <button type="submit" disabled={busy} className={primary}>{busy ? 'Scanning' : 'Scan'}</button>
        <button type="button" onClick={onCancel} className={button}>Cancel</button>
      </div>
    </form>
  )
}
