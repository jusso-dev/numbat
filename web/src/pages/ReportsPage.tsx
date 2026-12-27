import { useState } from 'react'
import { CheckFile } from '../components/CheckFile'
import { api, saveFile, type ExportedFile } from '../lib/api'
import { button as secondary, field, primary } from '../components/styles'
import { SectionCard } from '../components/ui'
import { DownloadMenu } from '../components/DownloadMenu'
import { printPage } from '../lib/printPage'

const FRAMEWORKS = [
  { id: 'essential-eight', label: 'Essential Eight' },
  { id: 'asd-essentials', label: 'ASD Essentials' },
  { id: 'australian-ism', label: 'Australian ISM' },
  { id: 'cis-benchmarks', label: 'CIS Controls' },
  { id: 'iso-27001', label: 'ISO/IEC 27001' },
  { id: 'nist-csf', label: 'NIST CSF' },
  { id: 'cyber-essentials', label: 'Cyber Essentials' },
]

const SECTIONS = [
  { id: 'include_attack_paths', label: 'Attack paths' },
  { id: 'include_vuln_queue', label: 'Vulnerabilities' },
  { id: 'include_device_matrix', label: 'Endpoints' },
  { id: 'include_m365', label: 'Microsoft 365' },
  { id: 'include_cloud', label: 'Cloud settings' },
  { id: 'include_audit_proof', label: 'Audit log check' },
]


function Choices({ legend, options, chosen, onChange }: {
  legend: string
  options: Array<{ id: string; label: string }>
  chosen: string[]
  onChange: (ids: string[]) => void
}) {
  return (
    <fieldset>
      <legend className="text-sm font-medium text-ink">{legend}</legend>
      <div className="mt-2 grid gap-2 sm:grid-cols-2">
        {options.map((o) => (
          <label key={o.id} className="flex items-center gap-2 text-sm text-ink-2">
            <input
              type="checkbox"
              checked={chosen.includes(o.id)}
              onChange={(e) => onChange(e.target.checked ? [...chosen, o.id] : chosen.filter((id) => id !== o.id))}
            />
            {o.label}
          </label>
        ))}
      </div>
    </fieldset>
  )
}

export function ReportsPage({ canReadAudit = false }: { canReadAudit?: boolean }) {
  const [title, setTitle] = useState('Cyber security report')
  const [audience, setAudience] = useState<'board' | 'technical'>('board')
  const [frameworks, setFrameworks] = useState(FRAMEWORKS.map((f) => f.id))
  const [sections, setSections] = useState(SECTIONS.map((s) => s.id))
  const [preview, setPreview] = useState('')
  const [busy, setBusy] = useState('')
  const [problem, setProblem] = useState('')
  const [saved, setSaved] = useState<ExportedFile | null>(null)

  const run = async (name: string, work: () => Promise<void>) => {
    setBusy(name)
    setProblem('')
    try {
      await work()
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Something went wrong. Try again.')
    } finally {
      setBusy('')
    }
  }
  const options = () => ({ title, audience, frameworks, ...Object.fromEntries(SECTIONS.map((s) => [s.id, sections.includes(s.id)])) })
  const download = (name: string, get: () => Promise<ExportedFile>) =>
    run(name, async () => {
      const file = await get()
      saveFile(file)
      setSaved(file)
    })

  return (
    <div className="grid items-start gap-6 xl:grid-cols-5">
      <SectionCard title="Make a report" className="xl:col-span-3">
        <div className="space-y-6">
          <div>
            <label htmlFor="report-title" className="text-sm font-medium text-ink">Title</label>
            <input
              id="report-title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className={field}
            />
          </div>
          <fieldset>
            <legend className="text-sm font-medium text-ink">Who is it for?</legend>
            <div className="mt-2 grid gap-2 text-sm text-ink-2">
              <label className="flex items-center gap-2">
                <input type="radio" name="audience" checked={audience === 'board'} onChange={() => setAudience('board')} />
                Executives and the board: what matters most, on a few pages
              </label>
              <label className="flex items-center gap-2">
                <input type="radio" name="audience" checked={audience === 'technical'} onChange={() => setAudience('technical')} />
                Assessors and engineers: every update, attack path and control
              </label>
            </div>
          </fieldset>
          <div className="grid gap-6 sm:grid-cols-2">
            <Choices legend="Sections" options={SECTIONS} chosen={sections} onChange={setSections} />
            <Choices legend="Compliance frameworks" options={FRAMEWORKS} chosen={frameworks} onChange={setFrameworks} />
          </div>
          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={busy !== ''}
              onClick={() => void run('preview', async () => setPreview(await (await api.report('html', options())).blob.text()))}
              className={primary}
            >
              {busy === 'preview' ? 'Preparing...' : 'Preview'}
            </button>
            <DownloadMenu
              disabled={busy !== ''}
              choices={[
                { label: 'PDF, from the print window', go: () => void run('pdf', async () => printPage(await (await api.report('html', options())).blob.text())) },
                { label: 'Web page (HTML)', go: () => void download('html', () => api.report('html', options())) },
                { label: 'Spreadsheet (CSV)', go: () => void download('csv', () => api.report('csv', options())) },
                { label: 'All the data (JSON)', go: () => void download('json', () => api.report('json', options())) },
              ]}
            />
          </div>
        </div>
      </SectionCard>

      <div className="space-y-6 xl:col-span-2">
      {canReadAudit && (
        <SectionCard title="Evidence pack for an auditor">
          <p className="text-sm text-ink-2">
            A ZIP with the full report, every control and vulnerability, the attack paths, and the audit log. It lists the
            SHA-256 checksum of each file.
          </p>
          <button
            type="button"
            disabled={busy !== ''}
            onClick={() => void download('pack', () => api.evidencePack({ ...options(), audience: 'technical' }))}
            className={`mt-4 ${secondary}`}
          >
            {busy === 'pack' ? 'Preparing...' : 'Download evidence pack'}
          </button>
        </SectionCard>
      )}
      {canReadAudit && <CheckFile />}
      <div role="status" className="text-sm empty:hidden">
        {problem && <p className="text-critical">{problem}</p>}
        {saved && !problem && (
          <p className="text-ink-2">
            Saved {saved.filename}. Its SHA-256 checksum is in the audit log, so anyone can check that a copy has not been changed:{' '}
            <span className="break-all font-mono text-xs">{saved.sha256}</span>
          </p>
        )}
      </div>

      </div>

      {preview && (
        <section className="xl:col-span-5">
          <h2 className="mb-3 text-base font-semibold text-ink">Preview</h2>
          <iframe title="Report preview" sandbox="" srcDoc={preview} className="panel h-[46rem] w-full" />
        </section>
      )}
    </div>
  )
}
