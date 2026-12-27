import { useCallback, useEffect, useState } from 'react'
import { FixForm } from '../components/heal/FixForm'
import { Finished, Running, Waiting, type Act } from '../components/heal/Rollouts'
import { SavedFixes } from '../components/heal/SavedFixes'
import { Windows } from '../components/heal/Windows'
import { button, primary, reason } from '../components/paths/PathDetail'
import { Ticketing } from '../components/Ticketing'
import { api } from '../lib/api'
import { changes, endpoints, whatItDoes, when, type FixRequest } from '../lib/heal'
import type { HealJob, HealPolicy, MaintenanceWindow, Principal } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { useTab } from '../lib/address'
import { Loading } from '../components/Loading'
import { dangerButton } from '../components/styles'

type Tab = 'fixes' | 'new' | 'saved' | 'windows'
const TABS: Array<[Tab, string]> = [
  ['fixes', 'Fixes'],
  ['new', 'New fix'],
  ['saved', 'Saved fixes'],
  ['windows', 'Maintenance windows and tickets'],
]
const SHOWN = 10
/** Work that cannot go on until someone decides something, most serious first. */
const TO_DECIDE = ['halted', 'pending_approval', 'ring_completed']

type Loaded = {
  jobs: HealJob[]
  sample: boolean
  selfApproval: boolean
  policies: HealPolicy[]
  windows: MaintenanceWindow[]
  catalogue: Awaited<ReturnType<typeof api.healCatalogues>>
  tickets: Awaited<ReturnType<typeof api.psaOverview>>
}

/** A plan made for one endpoint is still only for that endpoint. */
const fromPlan = (plan: HealJob): FixRequest => {
  const [first, ...others] = plan.tasks
  return { ...plan, device: first && others.length === 0 ? { id: first.device_id, hostname: first.hostname } : undefined }
}

export function AutoHealPage({ principal, request, onRequestTaken }: { principal: Principal; request: FixRequest | null; onRequestTaken: () => void }) {
  const can = (p: string) => principal.permissions.includes(p)
  const [data, setData] = useState<Loaded | null>(null)
  const [tab, setTab] = useTab<Tab>('fixes', TABS.map(([id]) => id))
  const [draft, setDraft] = useState<{ n: number; fix: FixRequest | null }>({ n: 0, fix: request })
  const [message, setMessage] = useState('')
  const [problem, setProblem] = useState('')
  const [all, setAll] = useState(false)

  const load = useCallback(async () => {
    const [jobs, policies, windows, catalogue, tickets] = await Promise.all([
      api.healJobs(), api.healPolicies(), api.maintenanceWindows(), api.healCatalogues(), api.psaOverview(),
    ])
    setData({
      jobs: jobs.jobs,
      sample: Boolean(jobs.simulation_enabled),
      selfApproval: Boolean(jobs.self_approval_allowed),
      policies: policies.policies,
      windows: windows.windows,
      catalogue,
      tickets,
    })
  }, [])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(reason(e)))
  }, [load])

  const start = useCallback((fix: FixRequest | null) => {
    setDraft((d) => ({ n: d.n + 1, fix }))
    setMessage('')
    setProblem('')
    setTab('new')
  }, [setTab])
  useEffect(() => {
    if (!request) return
    start(request)
    onRequestTaken()
  }, [request, start, onRequestTaken])

  // Endpoints report in the background, so keep a running rollout up to date.
  const busy = data?.jobs.some((j) => j.status === 'in_progress' || j.promote_hold) ?? false
  useEffect(() => {
    if (!busy) return
    const timer = setInterval(() => {
      if (!document.hidden) load().catch(() => undefined) // the next try will do
    }, 20_000)
    return () => clearInterval(timer)
  }, [busy, load])

  const act: Act = async (work, done) => {
    setProblem('')
    setMessage('')
    try {
      await work()
      setMessage(done)
    } catch (e) {
      setProblem(reason(e))
    }
    await load().catch((e: unknown) => setProblem(reason(e)))
  }

  if (!data) return problem ? <p role="alert" className="text-sm text-critical">{problem}</p> : <Loading />

  const settings = data.catalogue.benchmark_fixes
  const live = data.jobs.filter((j) => !j.dry_run)
  const toDecide = live.filter((j) => TO_DECIDE.includes(j.status) && !j.promote_hold).sort((a, b) => TO_DECIDE.indexOf(a.status) - TO_DECIDE.indexOf(b.status))
  const running = live.filter((j) => j.status === 'in_progress' || j.status === 'paused' || j.promote_hold)
  const canOverrule = (j: HealJob) => can('heal:approve') && (data.selfApproval || j.requested_by.toLowerCase() !== principal.email.toLowerCase())
  const plans = data.jobs.filter((j) => j.dry_run && j.status === 'dry_run_planned')
  const finished = live.filter((j) => !toDecide.includes(j) && !running.includes(j))
  const tabs = TABS.filter(([id]) => id !== 'new' || can('heal:plan'))
  const lead = [...toDecide, ...running].find((j) => j.status !== 'halted')?.id
  const heading = 'text-base font-semibold text-ink'

  return (
    <div>
      <Tabs
        label="Auto-Heal"
        tabs={tabs.map(([id, label]) => [id, id === 'fixes' && toDecide.length > 0 ? `${label} (${toDecide.length} to decide)` : label] as const)}
        value={tab}
        onChange={(id) => {
          setMessage('')
          setProblem('')
          setTab(id)
        }}
      />
      <div aria-live="polite" className="text-sm">
        {message && <p className="mb-6 text-good">{message}</p>}
        {problem && <p role="alert" className="mb-6 text-critical">{problem}</p>}
      </div>

      <div role="tabpanel">
        {tab === 'fixes' && (
          <div className="space-y-8">
            {data.jobs.length === 0 && (
              <div className="space-y-3 text-sm text-ink-2">
                <h2 className={heading}>No fixes yet</h2>
                <p>
                  Auto-Heal updates apps, removes ones nobody supports any more, and corrects Windows settings. One person asks,
                  another approves, and the change goes to a few canary endpoints before anyone else gets it.
                </p>
                {can('heal:plan') && <button type="button" onClick={() => start(null)} className={primary}>New fix</button>}
              </div>
            )}
            {toDecide.length > 0 && (
              <section>
                <h2 className={heading}>Needs a decision</h2>
                <ul className="mt-3 space-y-4">
                  {toDecide.map((j) =>
                    j.status === 'pending_approval' ? (
                      <Waiting key={j.id} job={j} principal={principal} settings={settings} selfApproval={data.selfApproval} lead={j.id === lead} act={act} />
                    ) : (
                      <Running key={j.id} job={j} settings={settings} canRun={can('heal:execute')} canOverrule={canOverrule(j)} sample={data.sample} lead={j.id === lead} act={act} />
                    ),
                  )}
                </ul>
              </section>
            )}
            {running.length > 0 && (
              <section>
                <h2 className={heading}>Under way</h2>
                <ul className="mt-3 space-y-4">
                  {running.map((j) => <Running key={j.id} job={j} settings={settings} canRun={can('heal:execute')} canOverrule={canOverrule(j)} sample={data.sample} lead={j.id === lead} act={act} />)}
                </ul>
              </section>
            )}
            {plans.length > 0 && (
              <section>
                <h2 className={heading}>Plans</h2>
                <p className="mt-1 text-sm text-ink-2">Nothing has been asked for yet, so nothing will run.</p>
                <ul className="panel-list mt-3 text-sm">
                  {plans.map((j) => (
                    <li key={j.id} className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3">
                      <div>
                        <p className="font-medium text-ink">{j.title}</p>
                        <p className="text-ink-2">
                          {whatItDoes(j)} on {endpoints(changes(j).length)}. Saved by {j.requested_by}, {when(j.created_at)}.
                        </p>
                      </div>
                      <div className="flex gap-2">
                        {can('heal:request') && (
                          <button type="button" aria-label={`Check and ask for it: ${j.title}`} onClick={() => start(fromPlan(j))} className={button}>Check and ask for it</button>
                        )}
                        {can('heal:execute') && (
                          <button type="button" aria-label={`Remove the plan ${j.title}`} onClick={() => void act(() => api.cancelHealJob(j.id, 'Plan removed'), 'Removed the plan.')} className={dangerButton}>Remove</button>
                        )}
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {finished.length > 0 && (
              <section>
                <h2 className={heading}>Finished</h2>
                <ul className="panel-list mt-3">
                  {(all ? finished : finished.slice(0, SHOWN)).map((j) => <Finished key={j.id} job={j} canRun={can('heal:execute')} act={act} />)}
                </ul>
                {finished.length > SHOWN && !all && (
                  <button type="button" onClick={() => setAll(true)} className={`mt-4 ${button}`}>Show all {finished.length}</button>
                )}
              </section>
            )}
          </div>
        )}

        {tab === 'new' && can('heal:plan') && (
          <FixForm
            key={draft.n}
            start={draft.fix}
            principal={principal}
            packages={data.catalogue.winget_packages}
            settings={settings}
            windows={data.windows}
            onAsked={async (job) => {
              await load()
              setDraft((d) => ({ n: d.n + 1, fix: null }))
              setMessage(job.dry_run ? 'Saved as a plan. An operator or admin can ask for it from here.' : 'Asked for. Someone else has to approve it before anything changes.')
              setTab('fixes')
            }}
            onSaved={async (name) => {
              await load()
              setMessage(`Saved "${name}".`)
              setTab('saved')
            }}
          />
        )}

        {tab === 'saved' && (
          <SavedFixes
            fixes={data.policies}
            settings={settings}
            windows={data.windows}
            canPlan={can('heal:plan')}
            canManage={can('settings:manage')}
            onUse={start}
            act={act}
          />
        )}

        {tab === 'windows' && (
          <div className="space-y-6">
            <Windows windows={data.windows} canManage={can('settings:manage')} act={act} reload={load} />
            <Ticketing configs={data.tickets.configs} tickets={data.tickets.tickets} canManage={can('settings:manage')} onChanged={load} />
          </div>
        )}
      </div>
    </div>
  )
}
