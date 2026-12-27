import { useCallback, useEffect, useState } from 'react'
import { EndpointDetail } from '../components/endpoints/EndpointDetail'
import { EndpointList, type Paths } from '../components/endpoints/EndpointList'
import { SoftwareList } from '../components/endpoints/SoftwareList'
import { reason } from '../components/paths/PathDetail'
import { api } from '../lib/api'
import { formatNumber } from '../lib/format'
import type { FixRequest } from '../lib/heal'
import type { Endpoint, FleetSoftwareEntry, Principal } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { openHere, useParam, useTab } from '../lib/address'
import { Loading } from '../components/Loading'

export function DevicesPage({
  principal,
  onPlanFix,
  onInspectAttackPaths,
}: {
  principal: Principal
  onPlanFix?: (fix: FixRequest) => void
  onInspectAttackPaths?: (query?: string) => void
}) {
  const [tab, setTab] = useTab<'endpoints' | 'software'>('endpoints', ['endpoints', 'software'])
  const [data, setData] = useState<{ devices: Endpoint[]; software: FleetSoftwareEntry[]; paths: Paths } | null>(null)
  const [open] = useParam('endpoint', '')
  const [message, setMessage] = useState('')
  const [problem, setProblem] = useState('')
  const can = (p: string) => principal.permissions.includes(p)

  const load = useCallback(async () => {
    const [devices, software, hosts] = await Promise.all([
      api.devices(),
      api.softwareCatalogue(),
      api.attackPathHosts().catch(() => null), // the list is still useful without them
    ])
    setData({ devices: devices.devices, software: software.items, paths: Object.fromEntries((hosts?.hosts ?? []).map((h) => [h.hostname.toUpperCase(), h])) })
  }, [])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(reason(e)))
  }, [load])

  const changed = async (said: string) => {
    await load().catch((e: unknown) => setProblem(reason(e)))
    setMessage(said)
  }
  const show = (id: string) => {
    setMessage('')
    openHere({ endpoint: id })
  }

  if (!data) return problem ? <p role="alert" className="text-sm text-critical">{problem}</p> : <Loading />

  const opened = data.devices.find((d) => d.id === open)
  if (open && opened) {
    return (
      <EndpointDetail
        id={open}
        paths={data.paths[opened.hostname.toUpperCase()]}
        principal={principal}
        onBack={() => show('')}
        onOpenPaths={onInspectAttackPaths}
        onPlanFix={onPlanFix}
        onChanged={load}
        onRemoved={async (hostname) => {
          show('')
          await changed(`Removed ${hostname}.`)
        }}
      />
    )
  }

  const tabs = [
    ['endpoints', `Endpoints (${formatNumber(data.devices.length)})`],
    ['software', `Software (${formatNumber(data.software.length)})`],
  ] as const
  return (
    <div>
      <Tabs label="Endpoints" tabs={tabs} value={tab} onChange={setTab} />
      <div aria-live="polite" className="text-sm">
        {message && <p className="mb-5 text-good">{message}</p>}
        {problem && <p role="alert" className="mb-5 text-critical">{problem}</p>}
      </div>
      <div role="tabpanel">
        {tab === 'endpoints' ? (
          <EndpointList devices={data.devices} paths={data.paths} canWrite={can('devices:write')} onOpen={show} onOpenPaths={onInspectAttackPaths} onChanged={changed} />
        ) : (
          <SoftwareList items={data.software} canExport={can('reports:export')} onPlanFix={can('heal:plan') ? onPlanFix : undefined} />
        )}
      </div>
    </div>
  )
}
