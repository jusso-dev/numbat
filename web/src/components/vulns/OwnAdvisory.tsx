import { useState } from 'react'
import { api } from '../../lib/api'
import { plural } from '../../lib/format'
import { button, field, primary, reason } from '../paths/PathDetail'

const EMPTY = { cve_id: '', title: '', affected_product: '', fixed_version: '', winget_id: '', cvss_score: '9.0', in_kev: true }

/** For a warning that arrives before the public databases have it, such as an alert from ASD. */
export function OwnAdvisory({ onAdded }: { onAdded: (message: string) => Promise<void> }) {
  const [open, setOpen] = useState(false)
  const [a, setA] = useState(EMPTY)
  const [problem, setProblem] = useState('')
  if (!open) return <button type="button" onClick={() => setOpen(true)} className={button}>Add a warning of your own</button>
  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const fixed = a.fixed_version.trim()
    try {
      const { advisory, matched_findings } = await api.createCustomAdvisory({
        cve_id: a.cve_id.trim(), title: a.title.trim(), affected_product: a.affected_product.trim(), version_lt: fixed, fixed_version: fixed, winget_id: a.winget_id.trim(), cvss_score: Number(a.cvss_score), in_kev: a.in_kev,
      })
      setA(EMPTY)
      setOpen(false)
      setProblem('')
      await onAdded(`Added ${advisory.cve_id}, and checked every endpoint for it. ${plural(matched_findings, 'vulnerability is', 'vulnerabilities are')} open in all.`)
    } catch (err) {
      setProblem(reason(err))
    }
  }
  const text = (key: 'cve_id' | 'title' | 'affected_product' | 'fixed_version' | 'winget_id', label: string, hint = '', optional = false) => (
    <label className="block font-medium text-ink-2">
      {label} {optional && <span className="font-normal text-muted">(optional)</span>}
      <input required={!optional} value={a[key]} onChange={(e) => setA({ ...a, [key]: e.target.value })} placeholder={hint} className={`${field} font-normal`} />
    </label>
  )
  return (
    <form onSubmit={(e) => void save(e)} className="max-w-2xl space-y-4 rounded-lg border border-rule bg-surface p-5 text-sm">
      <p className="text-ink-2">Use this when a warning arrives before the public databases have it, such as an alert from the Australian Signals Directorate.</p>
      <div className="grid gap-4 sm:grid-cols-2">
        {text('cve_id', 'Its number', 'CVE-2026-12345')}
        {text('title', 'What is wrong')}
        {text('affected_product', 'Software', 'As shown under Endpoints')}
        {text('fixed_version', 'First safe version', 'Leave empty if there is none', true)}
        {text('winget_id', 'Winget ID, so Auto-Heal can update it', 'Vendor.App', true)}
        <label className="block font-medium text-ink-2">
          Severity, from 0 to 10
          <input required type="number" min={0} max={10} step={0.1} value={a.cvss_score} onChange={(e) => setA({ ...a, cvss_score: e.target.value })} className={`${field} font-normal`} />
        </label>
      </div>
      <label className="flex items-center gap-2 text-ink-2">
        <input type="checkbox" checked={a.in_kev} onChange={(e) => setA({ ...a, in_kev: e.target.checked })} />
        Attackers are using it, so allow only 48 hours
      </label>
      {problem && <p role="alert" className="text-critical">{problem}</p>}
      <div className="flex gap-2">
        <button type="submit" className={primary}>Add it and check every endpoint</button>
        <button type="button" onClick={() => setOpen(false)} className={button}>Cancel</button>
      </div>
    </form>
  )
}
