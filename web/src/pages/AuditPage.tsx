import { useCallback, useEffect, useMemo, useState } from 'react'
import { button, field, primary, reason } from '../components/paths/PathDetail'
import { api } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import type { AuditEntry, AuditVerification } from '../lib/types'
import { useFilters } from '../lib/address'
import { rowClick } from '../lib/rowClick'
import { OpenButton } from '../components/OpenButton'
import { DownloadMenu } from '../components/DownloadMenu'
import { scrollable } from '../lib/scrollable'

const PAGE = 50
const KINDS: Array<[string, string]> = [
  ['', 'Everything'],
  ['sign-in', 'Signing in'],
  ['fixes', 'Fixes and approvals'],
  ['endpoints', 'Endpoints'],
  ['vulnerabilities', 'Vulnerabilities'],
  ['attack-paths', 'Attack paths'],
  ['scans', 'Scans'],
  ['microsoft-365', 'Microsoft 365'],
  ['reports', 'Compliance and reports'],
  ['settings', 'Settings'],
]
const FORMATS: Array<[string, string]> = [
  ['csv', 'Spreadsheet (CSV)'],
  ['jsonl', 'JSON lines, for a SIEM'],
  ['cef', 'CEF, for Microsoft Sentinel'],
  ['certificate', 'Integrity report, for an auditor'],
]

const time = (iso: string) =>
  new Date(iso).toLocaleString('en-AU', { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' })
const zone = new Date().toLocaleTimeString('en-AU', { timeZoneName: 'long' }).replace(/^.*?(?:am|pm)\s*/i, '')

type Filter = { search: string; kind: string; problems: boolean; from: string; to: string }
const NONE: Filter = { search: '', kind: '', problems: false, from: '', to: '' }

function queryFor(f: Filter): URLSearchParams {
  const q = new URLSearchParams()
  if (f.search.trim()) q.set('search', f.search.trim())
  if (f.kind) q.set('kind', f.kind)
  if (f.problems) q.set('problems', 'true')
  // Dates mean whole days where the reader is.
  if (f.from) q.set('from', new Date(`${f.from}T00:00:00`).toISOString())
  if (f.to) {
    const end = new Date(`${f.to}T00:00:00`)
    end.setDate(end.getDate() + 1)
    q.set('to', end.toISOString())
  }
  return q
}

export function AuditPage() {
  const [filter, set] = useFilters(NONE)
  const [typed, setTyped] = useState(filter.search)
  const [data, setData] = useState<{ entries: AuditEntry[]; total: number } | null>(null)
  const [problem, setProblem] = useState('')
  const query = useMemo(() => queryFor(filter), [filter])

  const load = useCallback(
    async (offset: number) => {
      const q = new URLSearchParams(query)
      q.set('limit', String(PAGE))
      q.set('offset', String(offset))
      return api.auditList(q)
    },
    [query],
  )
  useEffect(() => {
    let current = true
    load(0).then(
      (page) => {
        if (!current) return
        setProblem('')
        setData(page)
      },
      (e: unknown) => current && setProblem(reason(e)),
    )
    return () => {
      current = false
    }
  }, [load])
  useEffect(() => {
    if (typed === filter.search) return
    const wait = setTimeout(() => set({ search: typed }), 300)
    return () => clearTimeout(wait)
  }, [typed, filter.search, set])

  const more = async () => {
    if (!data) return
    try {
      const page = await load(data.entries.length)
      // New entries push older ones down, so the next page can start with some that are already here.
      const seen = new Set(data.entries.map((e) => e.seq))
      setData({ entries: [...data.entries, ...page.entries.filter((e) => !seen.has(e.seq))], total: page.total })
    } catch (e) {
      setProblem(reason(e))
    }
  }
  const filtered = query.toString() !== ''
  const label = 'font-medium text-ink-2'
  const input = `${field} font-normal`

  return (
    <div className="space-y-6 text-sm">
      <Integrity />

      <div className="flex flex-wrap items-end gap-3">
        <label className={label}>
          Search
          <input type="search" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="Person, endpoint, ticket or file" className={`${input} min-w-64`} />
        </label>
        <label className={label}>
          About
          <select value={filter.kind} onChange={(e) => set({ kind: e.target.value })} className={input}>
            {KINDS.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
          </select>
        </label>
        <label className={label}>
          From
          <input type="date" value={filter.from} max={filter.to || undefined} onChange={(e) => set({ from: e.target.value })} className={input} />
        </label>
        <label className={label}>
          To
          <input type="date" value={filter.to} min={filter.from || undefined} onChange={(e) => set({ to: e.target.value })} className={input} />
        </label>
        <label className="flex items-center gap-2 pb-2 text-ink-2">
          <input type="checkbox" checked={filter.problems} onChange={(e) => set({ problems: e.target.checked })} />
          Only what failed or was refused
        </label>
        {filtered && <button type="button" onClick={() => { setTyped(''); set(NONE) }} className={button}>Clear</button>}
      </div>

      {problem && <p role="alert" className="text-critical">{problem}</p>}
      {data && (
        <div>
          <div className="flex flex-wrap items-end justify-between gap-4">
            <p className="text-ink-2">{data.total === 1 ? '1 entry' : `${formatNumber(data.total)} entries`}{filtered && ' match'}. Times are {zone}.</p>
            {data.total > 0 && (
              <DownloadMenu choices={FORMATS.map(([id, label]) => ({ label, href: `/api/v1/audit/export?${new URLSearchParams([...query, ['format', id]]).toString()}` }))} />
            )}
          </div>
          {data.entries.length === 0 ? (
            <p className="py-8 text-ink-2">Nothing matches.</p>
          ) : (
            <div ref={scrollable('Audit log')} className="mt-4 panel relative overflow-x-auto">
              <table className="data-table lg:min-w-[52rem]">
                <thead>
                  <tr>
                    {['When', 'Who', 'What', 'From'].map((h) => <th key={h} scope="col">{h}</th>)}
                  </tr>
                </thead>
                <tbody className="text-ink-2">
                  {data.entries.map((e) => <Entry key={e.seq} e={e} />)}
                </tbody>
              </table>
            </div>
          )}
          {data.entries.length < data.total && data.entries.length > 0 && (
            <button type="button" onClick={() => void more()} className={`mt-4 ${button}`}>Show older entries</button>
          )}
        </div>
      )}
    </div>
  )
}

const OUTCOMES: Record<string, string> = { denied: 'Refused', failure: 'Failed', failed: 'Failed', timed_out: 'Failed', expired_offline: 'Failed' }

const show = (value: unknown): string => {
  if (Array.isArray(value)) return value.map(show).join(', ')
  if (value !== null && typeof value === 'object') return JSON.stringify(value)
  if (typeof value === 'boolean') return value ? 'Yes' : 'No'
  return String(value)
}

function Entry({ e }: { e: AuditEntry }) {
  const [open, setOpen] = useState(false)
  const facts: Array<[string, string]> = [
    ...Object.entries(e.details ?? {})
      .filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && v.length === 0))
      .map(([k, v]): [string, string] => [k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase()), show(v)]),
    ['Recorded as', `${e.action} on ${e.resource_type} ${e.resource_id}, outcome ${e.outcome}`],
    ['Entry', `${formatNumber(e.seq)}, with hash ${e.entry_hash}`],
    ['Entry before', `Hash ${e.prev_hash}`],
  ]
  return (
    <>
      <tr data-testid="audit-entry" onClick={rowClick(() => setOpen(!open))} className="cursor-pointer">
        <td className="whitespace-nowrap">
          <OpenButton open={open} onClick={() => setOpen(!open)} label={`${time(e.timestamp)}, ${open ? 'hide' : 'show'} details of entry ${e.seq}`}>{time(e.timestamp)}</OpenButton>
        </td>
        <td>
          {e.by}
          {!['agent', 'system', 'none', ''].includes(e.actor_role) && <p className="text-muted">{e.actor_role[0].toUpperCase() + e.actor_role.slice(1)}</p>}
        </td>
        <td className="max-w-md break-words text-ink">
          {e.said}
          {e.problem && <p className="font-medium text-critical">{OUTCOMES[e.outcome] ?? 'Refused'}</p>}
        </td>
        <td>{e.ip_address || ''}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={4} className="bg-paper px-4 py-4">
            <dl className="grid gap-x-6 gap-y-1.5 sm:grid-cols-[12rem_1fr]">
              {facts.map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="text-muted">{k}</dt>
                  <dd className="break-all text-ink">{v}</dd>
                </div>
              ))}
            </dl>
          </td>
        </tr>
      )}
    </>
  )
}

/** Whether the log has been changed, which is the first thing an auditor asks. */
function Integrity() {
  const [result, setResult] = useState<AuditVerification | null>(null)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const check = useCallback(async () => {
    setBusy(true)
    try {
      setResult(await api.auditVerify())
      setProblem('')
    } catch (e) {
      setProblem(reason(e))
    } finally {
      setBusy(false)
    }
  }, [])
  useEffect(() => {
    void check()
  }, [check])

  if (problem) return <p role="alert" className="text-critical">The audit log could not be checked. {problem}</p>
  if (!result) return <p className="text-ink-2">Checking that no entry has been changed</p>
  const sealed = result.sealed_to ?? 0
  return (
    <section aria-label="Integrity" className={result.valid ? 'panel p-5' : 'rounded-lg border border-critical-rule bg-critical-tint p-5'}>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className={`text-base font-semibold ${result.valid ? 'text-ink' : 'text-critical-strong'}`}>
            {result.valid ? `All ${plural(result.checked_entries, 'entry', 'entries')} match` : 'The audit log was altered'}
          </h2>
          <p className={`mt-1 ${result.valid ? 'text-ink-2' : 'text-critical-strong'}`}>
            {result.valid
              ? sealed > 0
                ? 'None has been changed, added out of order or removed.'
                : 'They are not sealed yet, so someone who can write to the database could still rewrite them all.'
              : `${(result.failure_reason ?? 'An entry does not match its hash').replace(/^./, (c) => c.toUpperCase())}. Keep a copy of the database, and find out who could change it.`}
          </p>
        </div>
        <button type="button" disabled={busy} onClick={() => void check()} className={result.valid ? button : primary}>{busy ? 'Checking' : 'Check again'}</button>
      </div>
      <details className="mt-3">
        <summary className="w-fit cursor-pointer text-ink-2 hover:text-ink">How this is checked</summary>
        <div className="mt-2 space-y-2 text-ink-2">
          <p>Each entry holds a hash of the one before it, so changing or removing one breaks every entry after it.</p>
          <p>
            {sealed > 0
              ? `Entries up to ${formatNumber(sealed)} are also sealed with a secret that is not in the database. Someone with only the database cannot rewrite them without being found out.`
              : 'The log is not sealed yet. New entries are sealed every 15 minutes, except in the sample estate.'}
            {(result.unchecked_seals ?? 0) > 0 && ` ${plural(result.unchecked_seals ?? 0, 'older seal')} used an earlier secret and cannot be checked.`}
          </p>
          <p className="break-all">The newest entry is {formatNumber(result.latest_seq)}, with hash {result.latest_hash}</p>
        </div>
      </details>
    </section>
  )
}
