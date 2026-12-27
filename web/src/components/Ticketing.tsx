import { useState } from 'react'
import { api, formatShortDate } from '../lib/api'
import type { PSAConfig, PSATicket } from '../lib/types'
import { DeliveryStatus, fieldStyle, labelStyle, linkButton, primaryButton, secondaryButton } from './Delivery'
import { SectionCard } from './ui'
import { dangerButton } from './styles'
import { scrollable } from '../lib/scrollable'

const SYSTEMS: Record<string, { label: string; address: string; user: string; userHint: string; secret: string; project?: string }> = {
  servicenow: {
    label: 'ServiceNow',
    address: 'https://your-agency.service-now.com',
    user: 'User name',
    userHint: 'An integration user with permission to create incidents. Leave it empty if you have an OAuth token.',
    secret: 'Password or OAuth token',
  },
  jira: {
    label: 'Jira',
    address: 'https://your-agency.atlassian.net',
    user: 'Email address',
    userHint: 'The account the API token belongs to. Leave it empty for a Data Center access token.',
    secret: 'API token',
    project: 'Project key',
  },
  zendesk: {
    label: 'Zendesk',
    address: 'https://your-agency.zendesk.com',
    user: 'Email address',
    userHint: 'Add /token to the end, such as alex@agency.gov.au/token. Leave it empty if you have an OAuth token, which Zendesk prefers.',
    secret: 'API token or OAuth token',
  },
  webhook: {
    label: 'Webhook',
    address: 'https://',
    user: 'User name',
    userHint: 'Leave it empty to send a bearer token.',
    secret: 'Password or token, if it needs one',
  },
}

/** Ticketing systems that hear about failed Auto-Heal work, and the tickets raised so far. */
export function Ticketing({
  configs,
  tickets,
  canManage,
  onChanged,
}: {
  configs: PSAConfig[]
  tickets: PSATicket[]
  canManage: boolean
  onChanged: () => Promise<void>
}) {
  const [adding, setAdding] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [provider, setProvider] = useState('servicenow')
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [project, setProject] = useState('')
  const [user, setUser] = useState('')
  const [secret, setSecret] = useState('')
  const system = SYSTEMS[provider]

  const run = async (action: () => Promise<unknown>) => {
    setError('')
    setBusy(true)
    try {
      await action()
      await onChanged()
      return true
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That did not work.')
      return false
    } finally {
      setBusy(false)
    }
  }

  const add = async (e: React.FormEvent) => {
    e.preventDefault()
    const ok = await run(() =>
      api.savePSAConfig({
        provider,
        name: name.trim() || system.label,
        endpoint_url: address.trim(),
        project_key: project.trim(),
        user: user.trim(),
        secret,
        enabled: true,
        auto_create_on_failure: true,
      }),
    )
    if (ok) {
      setAdding(false)
      setName('')
      setAddress('')
      setUser('')
      setSecret('')
    }
  }

  return (
    <SectionCard
      title="Tickets for failed work"
      action={
        canManage &&
        !adding && (
          <button type="button" className={secondaryButton} onClick={() => setAdding(true)}>
            Add ticketing system
          </button>
        )
      }
    >
      {error && (
        <p role="alert" className="mb-4 rounded-md border border-critical-rule bg-critical-tint px-3 py-2 text-sm text-critical">
          {error}
        </p>
      )}

      {adding && (
        <form onSubmit={(e) => void add(e)} className="mb-6 space-y-3 rounded-md bg-paper p-4">
          <label className={labelStyle}>
            System
            <select value={provider} onChange={(e) => setProvider(e.target.value)} className={fieldStyle}>
              {Object.entries(SYSTEMS).map(([id, s]) => (
                <option key={id} value={id}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>
          <label className={labelStyle}>
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder={system.label} className={fieldStyle} />
          </label>
          <label className={labelStyle}>
            Address
            <input
              required
              type="url"
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder={system.address}
              className={fieldStyle}
            />
          </label>
          {system.project && (
            <label className={labelStyle}>
              {system.project}
              <input required value={project} onChange={(e) => setProject(e.target.value)} placeholder="SEC" className={fieldStyle} />
            </label>
          )}
          <label className={labelStyle}>
            {system.user}
            <input value={user} autoComplete="off" onChange={(e) => setUser(e.target.value)} className={fieldStyle} />
            <span className="mt-1 block text-xs font-normal text-muted">{system.userHint}</span>
          </label>
          <label className={labelStyle}>
            {system.secret}
            <input
              type="password"
              required={provider !== 'webhook'}
              autoComplete="new-password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              className={fieldStyle}
            />
            <span className="mt-1 block text-xs font-normal text-muted">Encrypted, and not shown again.</span>
          </label>
          <div className="flex items-center gap-4 pt-1">
            <button type="submit" disabled={busy} className={primaryButton}>
              Add
            </button>
            <button type="button" className={`text-xs ${linkButton}`} onClick={() => setAdding(false)}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {configs.length === 0 && !adding && <p className="text-sm text-ink-2">No ticketing system is connected.</p>}
      <ul className="divide-y divide-rule text-sm">
        {configs.map((c) => (
          <li key={c.id} className="flex items-start justify-between gap-4 py-3 first:pt-0">
            <div className="min-w-0">
              <p className="font-medium text-ink">{c.name}</p>
              <p className="truncate text-xs text-muted">
                {SYSTEMS[c.provider]?.label ?? c.provider}
                {c.endpoint && `, ${c.endpoint}`}
              </p>
              {c.problem && <p className="mt-1 text-xs text-critical">{c.problem}</p>}
            </div>
            {canManage && (
              <div className="flex shrink-0 flex-wrap justify-end gap-2">
                <button
                  type="button"
                  disabled={busy}
                  className={secondaryButton}
                  aria-label={`Raise a test ticket in ${c.name}`}
                  onClick={() => void run(() => api.testPSA(c.id))}
                >
                  Raise a test ticket
                </button>
                <button
                  type="button"
                  disabled={busy}
                  className={dangerButton}
                  aria-label={`Remove ${c.name}`}
                  onClick={() => void run(() => api.deletePSAConfig(c.id))}
                >
                  Remove
                </button>
              </div>
            )}
          </li>
        ))}
      </ul>

      {tickets.length > 0 && (
        <>
          <h3 className="mt-5 text-sm font-semibold text-ink">Tickets</h3>
          <div ref={scrollable('Tickets')} className="mt-2 max-h-96 overflow-y-auto">
          <ul className="divide-y divide-rule text-sm">
            {tickets.map((t) => (
              <li key={t.id} className="py-3 first:pt-0">
                <div className="flex items-baseline justify-between gap-3">
                  <p className="font-medium text-ink">
                    {t.external_ref && <span className="mr-2 font-mono text-xs">{t.external_ref}</span>}
                    {t.title}
                  </p>
                  <span className="shrink-0 text-xs text-muted">{formatShortDate(t.created_at)}</span>
                </div>
                <p className="mt-0.5 whitespace-pre-line text-xs text-ink-2">{t.summary}</p>
                <p className="mt-1 text-xs">
                  <DeliveryStatus item={t} onRetry={canManage ? () => void run(() => api.retryTicket(t.id)) : undefined} />
                </p>
              </li>
            ))}
          </ul>
          </div>
        </>
      )}
    </SectionCard>
  )
}
