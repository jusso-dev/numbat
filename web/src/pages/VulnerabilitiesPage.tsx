import { useCallback, useEffect, useState } from 'react'
import { button, reason } from '../components/paths/PathDetail'
import { UpdateList } from '../components/UpdateList'
import { VulnerabilityData } from '../components/VulnerabilityData'
import { AcceptedRisks, AcceptRisk } from '../components/vulns/AcceptedRisks'
import { FindingList } from '../components/vulns/FindingList'
import { OwnAdvisory } from '../components/vulns/OwnAdvisory'
import { api } from '../lib/api'
import { formatNumber } from '../lib/format'
import type { FixRequest } from '../lib/heal'
import type { Principal, SoftwareUpdate, VulnException, VulnFeedStatus, VulnFinding } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { useTab } from '../lib/address'

type Tab = 'updates' | 'findings' | 'accepted' | 'data'
const WEEK = 7 * 24 * 60 * 60 * 1000

/** Something about the data that makes the rest of the page less trustworthy. */
function dataProblem(feed: VulnFeedStatus | null): string {
  if (!feed || feed.mode === 'sample' || feed.sync.running) return ''
  if (!feed.last_sync) return 'No vulnerability data is loaded, so nothing can be found.'
  const age = Date.now() - Date.parse(feed.last_sync)
  return age > WEEK ? `The vulnerability data is ${Math.floor(age / (WEEK / 7))} days old, so newer vulnerabilities will be missed.` : ''
}

export function VulnerabilitiesPage({
  principal,
  onPlanFix,
  onInspectAttackPaths,
}: {
  principal: Principal
  onPlanFix: (fix: FixRequest) => void
  onInspectAttackPaths?: (query?: string) => void
}) {
  const can = (p: string) => principal.permissions.includes(p)
  const [tab, setTab] = useTab<Tab>('updates', ['updates', 'findings', 'accepted', 'data'])
  const [data, setData] = useState<{ updates: SoftwareUpdate[]; accepted: VulnException[] } | null>(null)
  const [feed, setFeed] = useState<VulnFeedStatus | null>(null)
  const [paths, setPaths] = useState<Record<string, number>>({})
  const [names, setNames] = useState<Record<string, string> | null>(null)
  const [accepting, setAccepting] = useState<VulnFinding | null>(null)
  const [visit, setVisit] = useState(0)
  const [checks, setChecks] = useState(0)
  const [message, setMessage] = useState('')
  const [problem, setProblem] = useState('')

  const load = useCallback(async () => {
    const [updates, accepted] = await Promise.all([api.softwareUpdates(), api.vulnExceptions()])
    setData({ updates: updates.updates, accepted: accepted.exceptions })
    setVisit((n) => n + 1) // the list of findings reads its own page
  }, [])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(reason(e)))
    // The page is still useful without these.
    api.vulnFeedStatus().then(setFeed, () => undefined)
    api.attackPathHosts().then((res) => setPaths(res.cves), () => undefined)
    api.devices().then((res) => setNames(Object.fromEntries(res.devices.map((d) => [d.id, d.hostname]))), () => undefined)
  }, [load])

  const changed = useCallback(
    async (said: string) => {
      setProblem('')
      setMessage(said)
      await load().catch((e: unknown) => setProblem(reason(e)))
    },
    [load],
  )
  const attempt = async (work: () => Promise<string>) => {
    try {
      await changed(await work())
    } catch (e) {
      setMessage('')
      setProblem(reason(e))
    }
  }

  const live = data?.accepted.filter((e) => !e.expired).length
  const tabs: Array<[Tab, string, number | undefined]> = [
    ['updates', 'Updates to install', data?.updates.length],
    ['findings', 'All vulnerabilities', undefined],
    ['accepted', 'Accepted risks', live],
    ['data', 'Vulnerability data', undefined],
  ]
  const stale = dataProblem(feed)
  return (
    <div>
      <Tabs
        label="Vulnerabilities"
        tabs={tabs.map(([id, label, n]) => [id, n ? `${label} (${formatNumber(n)})` : label] as const)}
        value={tab}
        onChange={(id) => {
          setMessage('')
          setProblem('')
          setTab(id)
        }}
      />
      <div className="text-sm">
        {stale && tab !== 'data' && (
          <p className="mb-5 text-warning">
            {stale} <button type="button" onClick={() => setTab('data')} className="font-medium text-accent hover:underline">Update it</button>
          </p>
        )}
        <div aria-live="polite">
          {message && <p className="mb-5 text-good">{message}</p>}
          {problem && <p role="alert" className="mb-5 text-critical">{problem}</p>}
        </div>
      </div>

      <div role="tabpanel">
        {tab === 'updates' && data && (
          <UpdateList
            updates={data.updates}
            endpoints={names ? Object.keys(names).length : undefined}
            canPlan={can('heal:plan')}
            onPlan={(u) =>
              onPlanFix({
                action_type: u.kind === 'remove' ? 'app_uninstall' : 'winget_upgrade',
                package_id: u.winget_id,
                package_name: u.installed_name,
                target_version: u.kind === 'remove' ? undefined : u.update_to,
              })
            }
            onOpenPaths={onInspectAttackPaths}
          />
        )}
        {tab === 'findings' && (
          <FindingList key={visit} paths={paths} canPlan={can('heal:plan')} canAccept={can('risk:accept')} onPlanFix={onPlanFix} onOpenPaths={onInspectAttackPaths} onAccept={setAccepting} />
        )}
        {tab === 'accepted' && data && (
          <AcceptedRisks
            items={data.accepted}
            hostname={(id) => names?.[id] ?? 'an endpoint that has been removed'}
            canAccept={can('risk:accept')}
            onStop={(ex) =>
              attempt(async () => {
                await api.deleteVulnException(ex.id)
                return ex.expired ? 'Removed.' : `${ex.cve_id} counts again.`
              })
            }
          />
        )}
        {tab === 'data' && (
          <div className="space-y-6">
            <VulnerabilityData canSync={can('vulns:sync')} started={checks} onChanged={load} onNotice={setMessage} />
            {can('vulns:sync') && (
              <div className="flex flex-wrap items-start gap-2">
                <OwnAdvisory onAdded={changed} />
                <button
                  type="button"
                  onClick={() =>
                    void attempt(async () => {
                      const { matched_findings: found } = await api.reassessVulns()
                      if (found !== undefined) return `Every endpoint was checked again. ${formatNumber(found)} vulnerabilities are open.`
                      setChecks((n) => n + 1)
                      return ''
                    })
                  }
                  className={button}
                >
                  Check every endpoint again
                </button>
              </div>
            )}
          </div>
        )}
      </div>
      {accepting && (
        <AcceptRisk
          finding={accepting}
          onClose={() => setAccepting(null)}
          onDone={async (said) => {
            setAccepting(null)
            await changed(said)
          }}
        />
      )}
    </div>
  )
}
