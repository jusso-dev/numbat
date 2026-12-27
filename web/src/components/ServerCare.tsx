import { useCallback, useEffect, useState } from 'react'
import { api, saveFile, type DatabaseBackups, type HealthCheck, type SettingsComparison } from '../lib/api'
import { formatNumber, plural } from '../lib/format'
import { ConfirmButton } from './ConfirmButton'
import { CopyButton } from './Copyable'
import { SectionCard, StatusBadge } from './ui'
import { button } from './styles'


const when = (iso: string) =>
  new Date(iso).toLocaleString('en-AU', { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' })
const reason = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong. Try again.')

/** The key that signs fixes, and how to replace it. */
export function SigningKey({ settings, canManage, onReplaced }: { settings: Record<string, unknown>; canManage: boolean; onReplaced: () => Promise<void> }) {
  const [notice, setNotice] = useState('')
  const key = String(settings.signing_public_key_b64 ?? '')
  const replacedAt = String(settings.signing_key_rotated_at ?? '')
  return (
    <SectionCard title="Key that signs fixes" subtitle="Agents only run a fix that this key has signed">
      <div className="flex items-start gap-2">
        <code className="min-w-0 flex-1 break-all rounded-md bg-paper-2 px-3 py-1.5 font-mono text-xs text-ink">{key}</code>
        <CopyButton text={key} label="Copy the public key" />
      </div>
      {replacedAt && <p className="mt-2 text-sm text-muted">Last replaced on {when(replacedAt)}</p>}
      {canManage && (
        <div className="mt-4">
          <ConfirmButton
            label="Replace the key"
            title="Replace the key that signs fixes?"
            confirm="Replace the key"
            className={button}
            onConfirm={async () => {
              try {
                await api.rotateSigningKey()
                await onReplaced()
                setNotice('The key was replaced. Agents will trust the new one at their next check-in.')
              } catch (e) {
                setNotice(reason(e))
              }
            }}
          >
            <p>Agents move to the new key at their next check-in, because the old key vouches for it. Fixes that are waiting are signed with the new key.</p>
            <p>You cannot go back to the old key.</p>
          </ConfirmButton>
        </div>
      )}
      <p role="status" className="mt-3 text-sm text-ink-2 empty:hidden">{notice}</p>
    </SectionCard>
  )
}

/** Daily copies of the database. */
export function Backups() {
  const [data, setData] = useState<DatabaseBackups | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const load = useCallback(() => api.databaseBackups().then(setData), [])
  useEffect(() => {
    load().catch((e: unknown) => setNotice(reason(e)))
  }, [load])
  const backUp = async () => {
    setBusy(true)
    setNotice('')
    try {
      await api.backUpDatabase()
      await load()
    } catch (e) {
      setNotice(reason(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <SectionCard
      title="Database backups"
      subtitle={data?.folder ? `Made every day in ${data.folder}. The newest ${data.keep} are kept` : undefined}
      action={data?.folder ? <button type="button" disabled={busy} onClick={() => void backUp()} className={button}>{busy ? 'Backing up...' : 'Back up now'}</button> : undefined}
    >
      {data && data.folder !== '' && data.backups.length === 0 && <p className="text-sm text-ink-2">None yet. The first is made within a day of starting.</p>}
      {data && data.backups.length > 0 && (
        <ul className="divide-y divide-rule text-sm">
          {data.backups.map((b) => (
            <li key={b.path} className="flex items-baseline justify-between gap-4 py-2">
              <span className="text-ink">{when(b.made_at)}</span>
              <span className="text-muted">{formatNumber(Math.max(1, Math.round(b.size_kib / 1024)))} MB</span>
            </li>
          ))}
        </ul>
      )}
      {data?.folder === '' && <p className="text-sm text-ink-2">The sample estate is not backed up.</p>}
      {data?.folder && (
        <p className="mt-3 text-sm text-muted">
          Copy them off this server too. Restoring one needs the same <code className="font-mono text-xs">NUMBAT_SESSION_SECRET</code>.
        </p>
      )}
      <p role="status" className="mt-2 text-sm text-critical empty:hidden">{notice}</p>
    </SectionCard>
  )
}

/** A copy of the settings for change control, and what has changed since an earlier one. */
export function SettingsCopy() {
  const [result, setResult] = useState<SettingsComparison | null>(null)
  const [problem, setProblem] = useState('')
  const attempt = async (work: () => Promise<void>) => {
    setProblem('')
    setResult(null)
    try {
      await work()
    } catch (e) {
      setProblem(reason(e))
    }
  }
  return (
    <SectionCard title="Copy of the settings" subtitle="It holds no secrets">
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void attempt(async () => saveFile(await api.settingsCopy()))} className={button}>Download a copy</button>
        <label className={`cursor-pointer focus-within:ring-2 focus-within:ring-focus ${button}`}>
          Compare with an earlier copy
          <input
            type="file"
            accept="application/json,.json"
            className="sr-only"
            onChange={(e) => {
              const file = e.target.files?.[0]
              e.target.value = ''
              if (file) void attempt(async () => setResult(await api.compareSettings(await file.text())))
            }}
          />
        </label>
      </div>
      {problem && <p role="alert" className="mt-3 text-sm text-critical">{problem}</p>}
      {result && (
        <div role="status" className="mt-4 text-sm text-ink-2">
          <p>
            {result.changes.length === 0 ? 'Nothing has changed since' : 'Changed since'} the copy {result.exported_by} made on {when(result.exported_at)}
            {result.changes.length === 0 ? '.' : ':'}
          </p>
          <ul className="mt-1 list-disc pl-5">
            {result.changes.map((c) => (
              <li key={c.section}>
                {c.section}: {[c.added && `${c.added} added`, c.changed && `${c.changed} changed`, c.removed && `${c.removed} removed`].filter(Boolean).join(', ')}
              </li>
            ))}
          </ul>
        </div>
      )}
    </SectionCard>
  )
}

/** Whether this server is set up properly and working. */
export function HealthChecks() {
  const [checks, setChecks] = useState<HealthCheck[] | null>(null)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const load = useCallback(async () => {
    setBusy(true)
    setProblem('')
    try {
      setChecks((await api.healthChecks()).checks)
    } catch (e) {
      setProblem(reason(e))
    } finally {
      setBusy(false)
    }
  }, [])
  useEffect(() => {
    void load()
  }, [load])
  const wrong = checks?.filter((c) => c.status !== 'pass').length ?? 0
  return (
    <SectionCard
      title={!checks ? 'Checking...' : wrong === 0 ? 'Everything is working' : `${plural(wrong, 'thing')} to look at`}
      action={<button type="button" disabled={busy} onClick={() => void load()} className={button}>Check again</button>}
    >
      {problem && <p role="alert" className="text-sm text-critical">{problem}</p>}
      <ul className="divide-y divide-rule text-sm">
        {(checks ?? []).map((c) => (
          <li key={c.id} className="grid gap-x-4 gap-y-1 py-3 sm:grid-cols-[6rem_1fr]">
            <div>
              <StatusBadge tone={c.status === 'pass' ? 'green' : c.status === 'warn' ? 'amber' : 'red'}>
                {c.status === 'pass' ? 'Good' : c.status === 'warn' ? 'Check' : 'Problem'}
              </StatusBadge>
            </div>
            <div>
              <p className="font-medium text-ink">{c.title}</p>
              <p className="mt-0.5 text-ink-2">{c.detail}</p>
              {c.action && <p className="mt-0.5 text-ink">{c.action}</p>}
            </div>
          </li>
        ))}
      </ul>
    </SectionCard>
  )
}
