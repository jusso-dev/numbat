import { useMemo, useState } from 'react'
import { api, saveFile } from '../../lib/api'
import { dayText, formatNumber, plural } from '../../lib/format'
import { endpoints, type FixRequest, FIX_STATUS } from '../../lib/heal'
import type { FleetSoftwareEntry } from '../../lib/types'
import { button, field, reason } from '../paths/PathDetail'
import { useParam, openAddress } from '../../lib/address'
import { link } from '../styles'
import { scrollable } from '../../lib/scrollable'

const SHOWN = 25

const SHOW: Array<[string, string, (s: FleetSoftwareEntry) => boolean]> = [
  ['all', 'Everything', () => true],
  ['vulnerable', 'With known vulnerabilities', (s) => s.open_vuln_count > 0],
  ['ended', 'No longer supported', (s) => s.end_of_life],
]
const some = (items: string[], most: number) => (items.length > most ? `${items.slice(0, most).join(', ')} and ${formatNumber(items.length - most)} more` : items.join(', '))

/** The product itself is gone. One with a newer release has to be moved, and removing it would take away something people use. */
const gone = (s: FleetSoftwareEntry) => s.end_of_life && !s.replace_with

/** Every app found on any endpoint, with the ones that need something first. */
export function SoftwareList({ items, canExport, onPlanFix }: { items: FleetSoftwareEntry[]; canExport: boolean; onPlanFix?: (fix: FixRequest) => void }) {
  const [search, setSearch] = useParam('search', '')
  const [show, setShow] = useParam('show', 'all')
  const [limit, setLimit] = useState(SHOWN)
  const [problem, setProblem] = useState('')
  const visible = useMemo(() => {
    const q = search.trim().toLowerCase()
    const test = SHOW.find(([id]) => id === show)?.[2] ?? (() => true)
    return items
      .filter((s) => test(s) && (!q || [s.name, s.publisher, ...s.hostnames].some((t) => t.toLowerCase().includes(q))))
      .sort((a, b) => Number(b.end_of_life) - Number(a.end_of_life) || b.open_vuln_count - a.open_vuln_count || b.device_count - a.device_count || a.name.localeCompare(b.name))
  }, [items, search, show])
  const download = () =>
    api.softwareList().then(
      (file) => {
        setProblem('')
        saveFile(file)
      },
      (e: unknown) => setProblem(reason(e)),
    )
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 text-sm">
        <div className="flex flex-wrap gap-3">
          <label className="font-medium text-ink-2">
            Search
            <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="App, publisher or endpoint" className={`${field} min-w-64 font-normal`} />
          </label>
          <label className="font-medium text-ink-2">
            Show
            <select value={show} onChange={(e) => setShow(e.target.value)} className={`${field} font-normal`}>
              {SHOW.map(([id, label, test]) => <option key={id} value={id}>{label} ({formatNumber(items.filter(test).length)})</option>)}
            </select>
          </label>
        </div>
        {canExport && (
          <button type="button" onClick={() => void download()} className={button}>Download as an SBOM</button>
        )}
      </div>
      {canExport && <p className="mt-2 text-sm text-muted">An SBOM is a software bill of materials. This one is in CycloneDX format, which most security tools can read.</p>}
      {problem && <p role="alert" className="mt-3 text-sm text-critical">{problem}</p>}

      {visible.length === 0 ? (
        <p className="py-10 text-sm text-ink-2">{items.length === 0 ? 'No endpoint has reported its software yet.' : 'Nothing matches.'}</p>
      ) : (
        <div ref={scrollable('Software')} className="mt-5 panel relative overflow-x-auto">
          <table className="data-table lg:min-w-[56rem]">
            <thead>
              <tr>
                {['App', 'Versions', 'Installed on', 'Known problems'].map((h) => <th key={h} scope="col">{h}</th>)}
                <th><span className="sr-only">Fix</span></th>
              </tr>
            </thead>
            <tbody className="text-ink-2">
              {visible.slice(0, limit).map((s) => (
                <tr key={`${s.name}-${s.publisher}`} data-testid="app">
                  <th scope="row" className="font-normal">
                    <span className="font-medium text-ink">{s.name}</span>
                    {s.publisher && <p className="text-muted">{s.publisher}</p>}
                  </th>
                  <td data-label="Versions" className="max-w-48 break-words">{some(s.versions, 3)}</td>
                  <td>
                    {endpoints(s.device_count)}
                    <p className="max-w-64 break-words text-muted">{some(s.hostnames, 3)}</p>
                  </td>
                  <td data-label="Known problems">
                    {s.end_of_life && (
                      <>
                        <p className="text-critical">
                          {(s.unsupported_versions?.length ?? 0) < s.versions.length ? `${some(s.unsupported_versions ?? [], 2)} no longer supported` : 'No longer supported'}
                          {s.support_ended && `, since ${dayText(s.support_ended)}`}
                        </p>
                        {s.replace_with && <p>Move to {s.replace_with}.</p>}
                      </>
                    )}
                    {s.open_vuln_count > 0 && <p>{plural(s.open_vuln_count, 'vulnerability', 'vulnerabilities')}</p>}
                    {!s.end_of_life && s.open_vuln_count === 0 && <span className="text-muted">{s.unchecked ? 'Not checked' : 'None'}</span>}
                  </td>
                  <td className="text-right">
                    {s.fix_status && <button type="button" onClick={() => openAddress('/auto-heal')} className={link}>{FIX_STATUS[s.fix_status]}</button>}
                    {onPlanFix && !s.fix_status && (gone(s) || (s.winget_id && s.open_vuln_count > 0)) && (
                      <button
                        type="button"
                        aria-label={`${gone(s) ? 'Remove' : 'Update'} with Auto-Heal: ${s.name}`}
                        onClick={() =>
                          onPlanFix({
                            action_type: gone(s) ? 'app_uninstall' : 'winget_upgrade',
                            package_id: s.winget_id,
                            package_name: s.name,
                            target_version: gone(s) ? undefined : s.fixed_version,
                            cve_id: s.top_cve_id,
                          })
                        }
                        className={`whitespace-nowrap ${button}`}
                      >
                        {gone(s) ? 'Remove' : 'Update'} with Auto-Heal
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {visible.length > limit && (
        <button type="button" onClick={() => setLimit(limit + SHOWN)} className={`mt-4 ${button}`}>
          Show {formatNumber(Math.min(SHOWN, visible.length - limit))} more of {formatNumber(visible.length - limit)}
        </button>
      )}
    </div>
  )
}
