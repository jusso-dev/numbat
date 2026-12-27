import { useCallback, useEffect, useRef, useState } from 'react'
import { FixPlanner } from '../components/paths/FixPlanner'
import { button, reason } from '../components/paths/PathDetail'
import { list } from '../lib/heal'
import { PathHistory } from '../components/paths/PathHistory'
import { PathList } from '../components/paths/PathList'
import { WhatToLookFor } from '../components/paths/WhatToLookFor'
import { api, saveFile, type AttackPathData, type AttackPathFormat } from '../lib/api'
import { plural } from '../lib/format'
import type { AttackPathRemediation, Principal } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { SectionCard } from '../components/ui'
import { link } from '../components/styles'
import { PageActions } from '../components/PageActions'
import { useParam, useTab } from '../lib/address'
import { Loading } from '../components/Loading'
import { DownloadMenu } from '../components/DownloadMenu'

type Tab = 'paths' | 'fixes' | 'history' | 'options'

const DOWNLOADS: Array<[AttackPathFormat, string]> = [
  ['html', 'Summary to print (HTML)'],
  ['markdown', 'Every path (Markdown)'],
  ['sarif', 'For code scanning tools (SARIF)'],
  ['navigator', 'For ATT&CK Navigator (JSON)'],
  ['json', 'All the data (JSON)'],
]

export function AttackPathsPage({
  principal,
  onPlanFix,
  onNavigate,
}: {
  principal: Principal
  onPlanFix: (fix: AttackPathRemediation) => void
  onNavigate: (page: string) => void
}) {
  const [data, setData] = useState<AttackPathData | null>(null)
  const [tab, setTab] = useTab<Tab>('paths', ['paths', 'fixes', 'history', 'options'])
  const [search, setSearch] = useParam('search', '')
  const [open, setOpen] = useParam('path', '')
  /** What the address asked for when the page opened. */
  const [asked] = useState({ path: open, text: search })
  const [problem, setProblem] = useState('')
  const [notice, setNotice] = useState('')
  const [checking, setChecking] = useState(false)

  const load = useCallback(async (text = '') => setData(await api.attackPaths(text)), [])
  useEffect(() => {
    const start = async () => {
      let found = await api.attackPaths(asked.text)
      if (asked.path && !found.analysis.paths.some((p) => p.id === asked.path)) found = await api.attackPaths(asked.path) // not among the most serious
      setData(found)
    }
    start().catch((e: unknown) => setProblem(reason(e)))
  }, [asked])

  // The server sends the most serious paths. When there are more, it has to do the searching.
  const partial = data !== null && data.analysis.summary.total_paths > data.analysis.paths.length
  const first = useRef(true)
  useEffect(() => {
    if (first.current) {
      first.current = false
      return
    }
    if (!partial) return
    const timer = setTimeout(() => void load(search.trim()).catch((e: unknown) => setProblem(reason(e))), 300)
    return () => clearTimeout(timer)
  }, [search, partial, load])

  if (problem && !data) return <p role="alert" className="py-10 text-center text-sm text-critical">{problem}</p>
  if (!data) return <Loading />

  const { summary } = data.analysis
  const best = data.analysis.choke_points.filter((c) => c.paths_broken > 0).slice(0, 3)
  const reload = () => load(search.trim())
  const checkAgain = async () => {
    setChecking(true)
    setProblem('')
    setNotice('')
    try {
      const { diff } = await api.scanAttackPaths({ re_evaluate_vulns: true })
      await reload()
      const added = diff.new_path_ids?.length ?? 0
      const closed = diff.broken_path_ids?.length ?? 0
      setNotice(added + closed === 0 ? 'Checked. Nothing has changed.' : `Checked. ${plural(added, 'new path')}, and ${closed} closed.`)
    } catch (e) {
      setProblem(reason(e))
    } finally {
      setChecking(false)
    }
  }

  return (
    <div>
      <div>
        <h2 className="text-base font-medium text-ink">
            {summary.total_paths === 0 && !summary.looked_at?.length
              ? 'There is nothing to look at yet'
              : summary.total_paths === 0
              ? 'Numbat found no way for an attacker to reach something important'
              : `There ${summary.total_paths === 1 ? 'is 1 way' : `are ${summary.total_paths.toLocaleString('en-AU')} ways`} an attacker could reach something important`}
          </h2>
          {summary.total_paths === 0 && (
            <p className="mt-0.5 text-sm text-ink-2">
              {summary.looked_at?.length
                ? `It looked at ${list(summary.looked_at)}. What it cannot see is not in this answer.`
                : 'Numbat looks for them once an endpoint reports, Microsoft 365 is connected, or something has been scanned.'}
            </p>
          )}
          {summary.critical_paths > 0 && (
            <p className="mt-0.5 text-sm text-ink-2">
              {summary.critical_paths.toLocaleString('en-AU')} {summary.critical_paths === 1 ? 'is' : 'are'} critical, which means someone outside could do it today.
            </p>
          )}
        </div>
      <PageActions>
        {principal.permissions.includes('scans:run') && (
          <button type="button" disabled={checking} onClick={() => void checkAgain()} className={button}>
            {checking ? 'Checking...' : 'Check again'}
          </button>
        )}
        {principal.permissions.includes('reports:export') && (
          <DownloadMenu
            choices={DOWNLOADS.map(([format, label]) => ({
              label,
              go: () => {
                setProblem('')
                api.exportAttackPaths(format).then(saveFile).catch((err: unknown) => setProblem(reason(err)))
              },
            }))}
          />
        )}
      </PageActions>
      {notice && <p role="status" className="mt-4 text-sm text-ink">{notice}</p>}
      {problem && <p role="alert" className="mt-4 text-sm text-critical">{problem}</p>}

      <Tabs
        label="Attack paths"
        tabs={[['paths', 'Paths'], ['fixes', 'Fixes'], ['history', 'History'], ['options', 'What to look for']]}
        value={tab}
        onChange={setTab}
        className="my-6"
      />

      {tab === 'paths' && (
        <div className="space-y-8">
          {best.length > 0 && !search && (
            <SectionCard
              title="Fix these first"
              flush
              action={
                data.analysis.choke_points.length > best.length && (
                  <button type="button" onClick={() => setTab('fixes')} className={`text-sm ${link}`}>
                    All {plural(data.analysis.choke_points.length, 'fix', 'fixes')}
                  </button>
                )
              }
            >
              <ol className="divide-y divide-rule text-sm">
                {best.map((c) => (
                  <li key={c.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-1 px-5 py-3">
                    <div className="min-w-0 flex-1 basis-72">
                      <p className="font-medium text-ink">{c.title}</p>
                      <p className="mt-0.5 text-ink-2">{c.remediation.summary}</p>
                    </div>
                    <p className="shrink-0 text-ink-2">Breaks {plural(c.paths_broken, 'path')}</p>
                  </li>
                ))}
              </ol>
            </SectionCard>
          )}
          <section>
            <h3 className="mb-3 text-base font-semibold text-ink">Paths</h3>
            <PathList
              paths={data.analysis.paths}
              total={summary.total_paths}
              matched={data.matched}
              search={search}
              onSearch={setSearch}
              showFirst={asked.path}
              open={open}
              onOpen={setOpen}
              assignments={data.assignments ?? []}
              principal={principal}
              onPlan={onPlanFix}
              onChanged={reload}
            />
          </section>
        </div>
      )}
      {tab === 'fixes' && <FixPlanner analysis={data.analysis} principal={principal} onOpenAutoHeal={() => onNavigate('auto-heal')} />}
      {tab === 'history' && (
        <PathHistory
          history={data.history}
          accepted={data.suppressions ?? []}
          paths={[...data.analysis.paths, ...(data.analysis.suppressed_paths ?? [])]}
          principal={principal}
          onChanged={reload}
        />
      )}
      {tab === 'options' && data.policy && <WhatToLookFor policy={data.policy} schedules={data.profiles ?? []} principal={principal} onChanged={reload} />}
    </div>
  )
}
