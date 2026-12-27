import { useCallback, useEffect, useState } from 'react'
import { isCovered, M365CoverageGaps, M365NotConnected } from '../components/M365Coverage'
import { Checks, Devices, Email, Hunting, Identity, SharePoint } from '../components/M365Tabs'
import { api, formatShortDate, saveFile, type HuntingQuery, type M365Data } from '../lib/api'
import type { ConditionalAccessTemplate, Principal } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { button } from '../components/styles'
import { PageActions } from '../components/PageActions'
import { useTab } from '../lib/address'
import { Loading } from '../components/Loading'

type Tab = 'checks' | 'identity' | 'devices' | 'email' | 'sharepoint' | 'hunting'
const TABS: Array<[Tab, string]> = [
  ['checks', 'Checks'],
  ['identity', 'Identity'],
  ['devices', 'Devices'],
  ['email', 'Email'],
  ['sharepoint', 'SharePoint'],
  ['hunting', 'Hunting queries'],
]

export function M365Page({ principal, onInspectAttackPaths }: { principal: Principal; onInspectAttackPaths?: (query?: string) => void }) {
  const [data, setData] = useState<M365Data | null>(null)
  const [templates, setTemplates] = useState<ConditionalAccessTemplate[]>([])
  const [queries, setQueries] = useState<HuntingQuery[]>([])
  const [tab, setTab] = useTab<Tab>('checks', TABS.map(([id]) => id))
  const [syncing, setSyncing] = useState(false)
  const [problem, setProblem] = useState('')

  const loadTemplates = useCallback(async () => setTemplates((await api.m365CATemplates()).templates), [])
  useEffect(() => {
    const load = async () => {
      setData(await api.m365())
      await loadTemplates()
      setQueries((await api.kqlHuntingPack()).queries)
    }
    load().catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'Microsoft 365 results could not be loaded.'))
  }, [loadTemplates])

  const readAgain = async () => {
    setSyncing(true)
    setProblem('')
    try {
      setData(await api.syncM365())
      await loadTemplates()
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Microsoft 365 could not be read.')
    } finally {
      setSyncing(false)
    }
  }

  const note = problem && <p role="alert" className="mb-6 text-sm text-critical">{problem}</p>
  if (!data) return note || <Loading />

  const { snapshot: snap } = data
  const again = principal.permissions.includes('m365:sync') && (
    <button type="button" disabled={syncing} onClick={() => void readAgain()} className={button}>
      {syncing ? 'Reading...' : 'Read Microsoft 365 again'}
    </button>
  )
  if (snap.mode === 'not_connected') {
    return (
      <>
        {note}
        <M365NotConnected snap={snap} action={again} />
      </>
    )
  }

  const checked = snap.findings.filter((f) => f.status !== 'not_assessed')
  const failed = checked.filter((f) => f.status === 'fail').length
  return (
    <div>
      {note}
      <div>
          <h2 className="text-base font-medium text-ink">
            {failed === 0 ? `All ${checked.length} checks pass` : `${failed} of ${checked.length} checks need attention`}
          </h2>
          <p className="mt-0.5 text-sm text-ink-2">
            {snap.tenant_name}, read {formatShortDate(snap.synced_at)}.
            {isCovered(snap.coverage, 'secure_score') && ` Microsoft Secure Score is ${snap.secure_score_pct}%.`}
          </p>
        </div>
      <PageActions>
        {onInspectAttackPaths && (
          <button type="button" onClick={() => onInspectAttackPaths('Microsoft 365')} className={button}>
            See attack paths
          </button>
        )}
        <button type="button" onClick={() => { setProblem(''); api.m365ChecksCSV().then(saveFile).catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The Microsoft 365 checks could not be exported.')) }} className={button}>
          Export checks CSV
        </button>
        {again}
      </PageActions>

      <Tabs label="Microsoft 365" tabs={TABS} value={tab} onChange={setTab} className="my-6" />

      {tab === 'checks' && (
        <div className="space-y-8">
          <M365CoverageGaps coverage={snap.coverage} />
          <Checks snap={snap} />
        </div>
      )}
      {tab === 'identity' && <Identity snap={snap} templates={templates} />}
      {tab === 'devices' && <Devices snap={snap} comparison={data.intune_correlation ?? []} vulnerabilities={data.defender_correlation ?? []} />}
      {tab === 'email' && <Email snap={snap} />}
      {tab === 'sharepoint' && <SharePoint snap={snap} />}
      {tab === 'hunting' && <Hunting queries={queries} />}
    </div>
  )
}
