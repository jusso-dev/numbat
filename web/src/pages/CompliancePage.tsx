import { useCallback, useEffect, useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { EssentialEightMatrix } from '../components/EssentialEightMatrix'
import { StatusBadge } from '../components/ui'
import { api } from '../lib/api'
import type { CompliancePosture, ControlStatus, FrameworkScore } from '../lib/types'
import { smallButton as button, inputStyle, button as wide } from '../components/styles'
import { useParam, useTab } from '../lib/address'
import { Loading } from '../components/Loading'
import { Tabs } from '../components/Tabs'
import { Essentials } from '../components/Essentials'
import { useCapped } from '../components/capped'

/** Where a control that is not met can be dealt with. */
interface ControlLink {
  fix?: { id: string; label: string }
  page?: { id: string; label: string }
  paths?: string
}

const FIXES: Array<[string[], ControlLink]> = [
  [['ISM-1962', 'CIS-4.8', 'CE-CFG'], { fix: { id: 'disable_smbv1', label: 'Turn off SMBv1' }, paths: 'SMBv1' }],
  [['ISM-0459', 'CIS-3.6', 'A.8.1', 'PR.DS-01'], { fix: { id: 'enable_bitlocker', label: 'Turn on BitLocker' }, paths: 'BitLocker' }],
  [['ISM-1416', 'CIS-4.5', 'CE-FW'], { fix: { id: 'enable_firewall_all', label: 'Turn on the firewall' }, paths: 'Firewall' }],
  [['CIS-10.5', 'P4'], { fix: { id: 'enable_defender_asr', label: 'Turn on attack surface reduction' }, paths: 'ASR' }],
  [['CIS-10.1', 'CE-MAL', 'A.8.7'], { fix: { id: 'enable_defender_realtime', label: 'Turn on Defender' }, paths: 'Defender' }],
  [['ISM-1488', 'P3'], { fix: { id: 'restrict_office_macros', label: 'Block Office macros' }, paths: 'Macro' }],
  [['ISM-1685', 'P5'], { fix: { id: 'enable_windows_laps', label: 'Turn on Windows LAPS' }, paths: 'LAPS' }],
  [
    ['P2', 'P6', 'ISM-1690', 'ISM-1691', 'ISM-1692', 'ISM-1693', 'ISM-1694', 'ISM-1695', 'ISM-1696', 'ISM-1876', 'ISM-1877', 'ISM-1901', 'ISM-1902', 'CIS-7.4', 'A.8.8', 'PR.PS-02', 'CE-UPD'],
    { page: { id: 'vulnerabilities', label: 'See vulnerabilities' }, paths: 'CVE' },
  ],
  [
    ['P7', 'CIS-M365-1.1.3', 'CIS-M365-5.2.2.3', 'PR.AA-03', 'A.8.5', 'ISM-1504', 'ISM-1540', 'ISM-1649', 'ISM-1872'],
    { page: { id: 'm365', label: 'Open Microsoft 365' }, paths: 'Entra' },
  ],
]
const LINKS = new Map(FIXES.flatMap(([ids, link]) => ids.map((id) => [id, link] as const)))

const STATUS: Record<ControlStatus, { label: string; tone: 'green' | 'amber' | 'red' | 'slate'; order: number }> = {
  fail: { label: 'Not met', tone: 'red', order: 0 },
  partial: { label: 'Partly met', tone: 'amber', order: 1 },
  not_assessed: { label: 'No evidence', tone: 'slate', order: 2 },
  pass: { label: 'Met', tone: 'green', order: 3 },
}


const TABS = [
  ['essential-eight', 'Essential Eight'],
  ['essentials', 'ASD Essentials'],
  ['other', 'Other frameworks'],
] as const

function ExportButton({ framework, status }: { framework: string; status?: string }) {
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const save = async () => {
    setBusy(true)
    setFailed(false)
    try {
      const url = URL.createObjectURL(await api.exportComplianceCSV(framework, status))
      const a = document.createElement('a')
      a.href = url
      a.download = `numbat-compliance-${framework}.csv`
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      setFailed(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <span className="inline-flex shrink-0 items-center gap-3">
      {failed && <span className="text-xs text-critical">The download failed. Try again.</span>}
      <button type="button" disabled={busy} onClick={() => void save()} className={wide}>
        Download CSV
      </button>
    </span>
  )
}

export function CompliancePage({
  onNavigate,
  onInspectAttackPaths,
  onPlanBenchmarkFix,
  canPlanHeal = false,
  canAttest = false,
}: {
  onNavigate?: (page: string) => void
  onInspectAttackPaths?: (query?: string) => void
  onPlanBenchmarkFix?: (fixId: string) => void
  canPlanHeal?: boolean
  canAttest?: boolean
} = {}) {
  const [posture, setPosture] = useState<CompliancePosture | null>(null)
  const [failed, setFailed] = useState(false)
  const [tab, setTab] = useTab('essential-eight', TABS.map(([id]) => id))

  const reload = useCallback(async () => setPosture(await api.compliance()), [])
  useEffect(() => {
    reload().catch(() => setFailed(true))
  }, [reload])

  const links = (id: string) => {
    const link = LINKS.get(id)
    if (!link) return null
    return (
      <div className="mt-2 flex flex-wrap gap-2">
        {link.fix && canPlanHeal && onPlanBenchmarkFix && (posture?.windows_endpoints ?? 0) > 0 && (
          <button type="button" onClick={() => onPlanBenchmarkFix(link.fix!.id)} className={button}>
            {link.fix.label}
          </button>
        )}
        {link.page && onNavigate && (
          <button type="button" onClick={() => onNavigate(link.page!.id)} className={button}>
            {link.page.label}
          </button>
        )}
        {link.paths && onInspectAttackPaths && (
          <button type="button" onClick={() => onInspectAttackPaths(link.paths)} className={button}>
            See attack paths
          </button>
        )}
      </div>
    )
  }

  if (failed) return <p className="py-10 text-center text-sm text-critical">Compliance results could not be loaded. Reload the page to try again.</p>
  if (!posture) return <Loading />

  const eight = posture.frameworks.find((f) => f.framework_id === 'essential-eight')
  const level = posture.essential_eight_overall_ml
  return (
    <div>
      <Tabs label="Framework" tabs={TABS} value={tab} onChange={setTab} />
      {tab === 'essentials' && <Essentials canRate={canAttest} download={<ExportButton framework="asd-essentials" />} />}
      {tab === 'essential-eight' && (
        <section className="panel">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-rule px-5 py-4">
            <div>
              <h2 className="text-base font-semibold text-ink">
                Essential Eight: {/^ML\d$/.test(level) ? `Maturity Level ${level.slice(2)}` : 'level not confirmed'}
              </h2>
              <p className="mt-1 text-sm text-ink-2">
                {eight?.result}. A level is met only when every requirement has live evidence or a current attestation.
              </p>
            </div>
            <ExportButton framework="essential-eight" />
          </div>
          <EssentialEightMatrix
            strategies={posture.essential_eight_matrix}
            canAttest={canAttest}
            onAttested={reload}
            renderActions={(row) => links(row.code)}
          />
        </section>
      )}
      {tab === 'other' && <Frameworks frameworks={posture.frameworks.filter((f) => f.framework_id !== 'essential-eight')} links={links} />}
    </div>
  )
}

function Frameworks({ frameworks, links }: { frameworks: FrameworkScore[]; links: (id: string) => React.ReactNode }) {
  const [chosen, setChosen] = useParam('framework', frameworks[0]?.framework_id ?? '')
  const [status, setStatus] = useParam<'all' | ControlStatus>('result', 'all')
  const [search, setSearch] = useParam('search', '')
  const active = frameworks.find((f) => f.framework_id === chosen) ?? frameworks[0]
  if (!active) return null

  const q = search.trim().toLowerCase()
  const controls = active.controls
    .filter(
      (c) =>
        (status === 'all' || c.status === status) &&
        (!q || [c.control_id, c.title, c.evidence, c.remediation].some((text) => text.toLowerCase().includes(q))),
    )
    .sort((a, b) => STATUS[a.status].order - STATUS[b.status].order)
  const counts: Record<ControlStatus, number> = { fail: active.failing, partial: active.partial, not_assessed: active.not_assessed, pass: active.passing }

  return (
    <section>
      <p className="text-sm text-ink-2">
        Numbat can only check technical controls, so these results do not certify you.
      </p>
      <div className="mt-4 grid gap-6 lg:grid-cols-[18rem_minmax(0,1fr)]">
        <ul className="panel h-fit divide-y divide-rule">
          {frameworks.map((f) => (
            <li key={f.framework_id}>
              <button
                type="button"
                aria-pressed={f === active}
                onClick={() => setChosen(f.framework_id)}
                className={`w-full px-4 py-3 text-left ${f === active ? 'bg-accent-tint' : 'hover:bg-paper'}`}
              >
                <span className="block text-sm font-semibold text-ink">{f.name}</span>
                <span className="mt-0.5 block text-sm text-ink-2">{f.result}</span>
                <span className="mt-0.5 block text-xs text-muted">{f.coverage}</span>
              </button>
            </li>
          ))}
        </ul>

        <div className="min-w-0">
          <div className="mb-3 flex flex-wrap items-center gap-3 text-xs">
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Control or evidence"
              aria-label="Search controls"
              className={`w-56 ${inputStyle}`}
            />
            <select
              aria-label="Show controls that are"
              value={status}
              onChange={(e) => setStatus(e.target.value as 'all' | ControlStatus)}
              className={inputStyle}
            >
              <option value="all">All results ({active.controls.length})</option>
              {(Object.keys(STATUS) as ControlStatus[]).map((s) => (
                <option key={s} value={s}>
                  {STATUS[s].label} ({counts[s]})
                </option>
              ))}
            </select>
            <span className="ml-auto">
              <ExportButton framework={active.framework_id} status={status} />
            </span>
          </div>
          {controls.length === 0 ? (
            <p className="panel py-8 text-center text-sm text-muted">No controls match.</p>
          ) : (
            <Controls key={active.framework_id} controls={controls} links={links} />
          )}
        </div>
      </div>
    </section>
  )
}

function Controls({ controls, links }: { controls: FrameworkScore['controls']; links: (id: string) => React.ReactNode }) {
  const [listed, more] = useCapped(controls)
  return (
    <>
      <ul className="panel-list text-sm">
        {listed.map((c) => (
          <li key={c.control_id}>
            <details className="group">
              <summary className="own-arrow flex cursor-pointer items-start gap-3 py-2.5">
                <ChevronRight aria-hidden className="mt-0.5 h-4 w-4 shrink-0 text-muted transition-transform group-open:rotate-90" />
                <span className="w-24 shrink-0">
                  <StatusBadge tone={STATUS[c.status].tone}>{STATUS[c.status].label}</StatusBadge>
                </span>
                <span className="min-w-0 flex-1 text-ink">{c.title}</span>
                <span className="hidden shrink-0 text-xs text-muted sm:block">{c.control_id}</span>
              </summary>
              <div className="pb-4 pl-7 text-ink-2 sm:pl-[8.75rem]">
                <p>{c.evidence}</p>
                {c.status !== 'pass' && <p className="mt-1 text-ink">{c.remediation}</p>}
                <p className="mt-1 text-xs text-muted">
                  {c.control_id}. Checked using: {c.source}
                </p>
                {c.status !== 'pass' && links(c.control_id)}
              </div>
            </details>
          </li>
        ))}
      </ul>
      {more}
    </>
  )
}
