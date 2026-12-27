import { useCallback, useEffect, useState } from 'react'
import { api } from '../lib/api'
import type { APIToken, OpenSession } from '../lib/types'
import { SectionCard } from './ui'
import { field, link as linkButton, primary, button, dangerButton } from './styles'

const TOKEN_ROLES = [
  { role: 'collector', label: 'Collector', use: 'Uploads network scan results, and nothing else' },
  { role: 'analyst', label: 'Analyst', use: 'Reads everything and runs scans, for build pipelines' },
  { role: 'auditor', label: 'Auditor', use: 'Reads everything and the audit log, for a SIEM' },
  { role: 'viewer', label: 'Viewer', use: 'Reads everything except the audit log, for reporting tools' },
]

const formatDate = (iso: string) =>
  new Date(iso).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' })

function ago(iso: string): string {
  const minutes = Math.round((Date.now() - Date.parse(iso)) / 60000)
  if (minutes < 2) return 'now'
  if (minutes < 60) return `${minutes} minutes ago`
  const hours = Math.round(minutes / 60)
  if (hours < 48) return `${hours} ${hours === 1 ? 'hour' : 'hours'} ago`
  return formatDate(iso)
}

/** Names the browser and system. The full user agent is in the tooltip. */
function browserName(ua: string): string {
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : ''
  const system = /Windows/.test(ua) ? 'Windows' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /Linux/.test(ua) ? 'Linux' : ''
  if (browser && system) return `${browser} on ${system}`
  return browser || system || 'Unknown browser'
}


/** Who is signed in, and which API tokens exist. For administrators. */
export function AccessControl() {
  const [sessions, setSessions] = useState<OpenSession[]>([])
  const [current, setCurrent] = useState('')
  const [tokens, setTokens] = useState<APIToken[]>([])
  const [error, setError] = useState('')
  const [creating, setCreating] = useState(false)
  const [made, setMade] = useState<{ name: string; secret: string } | null>(null)
  const [copied, setCopied] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState('collector')
  const [days, setDays] = useState(90)

  const load = useCallback(async () => {
    const [s, t] = await Promise.all([api.sessions(), api.apiTokens()])
    setSessions(s.sessions)
    setCurrent(s.current)
    setTokens(t.tokens)
  }, [])

  const run = useCallback(
    async (action: () => Promise<unknown>) => {
      setError('')
      try {
        await action()
        await load()
        return true
      } catch (err) {
        setError(err instanceof Error ? err.message : 'That did not work.')
        return false
      }
    },
    [load],
  )

  useEffect(() => {
    void run(() => Promise.resolve())
  }, [run])

  const create = async (e: React.FormEvent) => {
    e.preventDefault()
    const ok = await run(async () => {
      const res = await api.createAPIToken({ name: name.trim(), role, days })
      setMade({ name: res.token.name, secret: res.secret })
      setCopied(false)
    })
    if (ok) {
      setCreating(false)
      setName('')
    }
  }

  const active = tokens.filter((t) => !t.revoked && Date.parse(t.expires_at) > Date.now())

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <SectionCard title="Signed in now">
        {error && (
          <p role="alert" className="mb-3 rounded-md border border-critical-rule bg-critical-tint px-3 py-2 text-sm text-critical">
            {error}
          </p>
        )}
        <ul className="divide-y divide-rule text-sm">
          {sessions.map((s) => (
            <li key={s.id} className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
              <div className="min-w-0">
                <p className="font-medium text-ink">
                  {s.display_name || s.email} <span className="font-normal text-muted">({s.role})</span>
                </p>
                <p className="truncate text-xs text-muted" title={s.user_agent}>
                  {browserName(s.user_agent)}, {s.ip_address}, last used {ago(s.last_seen_at)}
                </p>
              </div>
              {s.id === current ? (
                <span className="shrink-0 text-xs text-muted">This browser</span>
              ) : (
                <button
                  type="button"
                  className={`shrink-0 ${button}`}
                  aria-label={`Sign out ${s.display_name || s.email}`}
                  onClick={() => void run(() => api.endSession(s.id))}
                >
                  Sign out
                </button>
              )}
            </li>
          ))}
        </ul>
      </SectionCard>

      <SectionCard
        title="API tokens"
        subtitle="For network collectors and build pipelines"
        action={
          !creating && (
            <button
              type="button"
              onClick={() => setCreating(true)}
              className={button}
            >
              Create token
            </button>
          )
        }
      >
        {made && (
          <div role="status" className="mb-4 rounded-md border border-warning-rule bg-warning-tint px-3 py-3 text-sm text-warning">
            <p className="font-medium">Copy the token for {made.name} now. It will not be shown again.</p>
            <div className="mt-2 flex items-center gap-3">
              <code className="min-w-0 flex-1 break-all rounded bg-surface px-2 py-1.5 text-xs">{made.secret}</code>
              <button
                type="button"
                className={`text-xs ${linkButton}`}
                onClick={() => void navigator.clipboard.writeText(made.secret).then(() => setCopied(true))}
              >
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button type="button" className={`text-xs ${linkButton}`} onClick={() => setMade(null)}>
                Done
              </button>
            </div>
          </div>
        )}

        {creating && (
          <form onSubmit={(e) => void create(e)} className="mb-4 space-y-3 rounded-md bg-paper p-4 text-sm">
            <label className="block font-medium text-ink-2">
              Name
              <input
                required
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Where it will be used"
                className={field}
              />
            </label>
            <label className="block font-medium text-ink-2">
              Role
              <select value={role} onChange={(e) => setRole(e.target.value)} className={field}>
                {TOKEN_ROLES.map((r) => (
                  <option key={r.role} value={r.role}>
                    {r.label}
                  </option>
                ))}
              </select>
              <span className="mt-1 block text-xs font-normal text-muted">
                {TOKEN_ROLES.find((r) => r.role === role)?.use}
              </span>
            </label>
            <label className="block font-medium text-ink-2">
              Lasts for
              <select value={days} onChange={(e) => setDays(Number(e.target.value))} className={field}>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
                <option value={365}>1 year</option>
              </select>
            </label>
            <div className="flex gap-3 pt-1">
              <button type="submit" className={primary}>
                Create token
              </button>
              <button type="button" className={`text-xs ${linkButton}`} onClick={() => setCreating(false)}>
                Cancel
              </button>
            </div>
          </form>
        )}

        {active.length === 0 && !creating && !made && <p className="text-sm text-muted">There are no active tokens.</p>}
        <ul className="divide-y divide-rule text-sm">
          {active.map((t) => (
            <li key={t.id} className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
              <div className="min-w-0">
                <p className="font-medium text-ink">
                  {t.name} <span className="font-normal text-muted">({t.role})</span>
                </p>
                <p className="text-xs text-muted">
                  {t.last_used_at ? `Last used ${ago(t.last_used_at)}` : 'Never used'}. Expires {formatDate(t.expires_at)}. Created by {t.created_by}.
                </p>
              </div>
              <button
                type="button"
                className={`shrink-0 ${dangerButton}`}
                aria-label={`Revoke ${t.name}`}
                onClick={() => void run(() => api.revokeAPIToken(t.id))}
              >
                Revoke
              </button>
            </li>
          ))}
        </ul>
      </SectionCard>
    </div>
  )
}
