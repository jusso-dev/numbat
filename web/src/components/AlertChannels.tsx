import { useCallback, useEffect, useState } from 'react'
import { api, formatShortDate } from '../lib/api'
import type { AlertChannel, AlertEvent } from '../lib/types'
import { DeliveryStatus, fieldStyle, labelStyle, linkButton, primaryButton, secondaryButton } from './Delivery'
import { SectionCard } from './ui'
import { smallButton, dangerButton } from './styles'
import { scrollable } from '../lib/scrollable'

const EVENTS = [
  { id: 'audit.chain_corrupted', label: 'The audit log was altered' },
  { id: 'sla.48h_breach', label: 'A 48 hour patching deadline was missed' },
  { id: 'attack_path.critical_discovered', label: 'New critical attack path' },
  { id: 'attack_path.risk_gate_breached', label: 'Attack paths passed the limit you set' },
  { id: 'attack_path.sla_overdue', label: 'Attack path work is overdue' },
  { id: 'scan.new_critical_exposure', label: 'A scan found something new and serious' },
  { id: 'scan.schedule_failed', label: 'A scheduled scan could not run' },
  { id: 'heal.ring_halted', label: 'Auto-Heal stopped a rollout' },
  { id: 'heal.approval_invalid', label: 'The approval of a fix does not match it' },
  { id: 'm365.sync_failed', label: 'Microsoft 365 could not be read' },
  { id: 'cloud.read_failed', label: 'A cloud service could not be read' },
  { id: 'vuln.feeds_stale', label: 'Vulnerability data is out of date' },
  { id: 'backup.failed', label: 'The database could not be backed up' },
]

const PYTHON = `import hmac, hashlib

def is_from_numbat(raw_body: bytes, header: str, secret: str) -> bool:
    # header is request.headers["X-Numbat-Signature-256"]
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)`

const eventLabel = (id: string) => EVENTS.find((e) => e.id === id)?.label ?? id

/** Where alerts go, and whether they are getting there. */
export function AlertChannels({ canManage }: { canManage: boolean }) {
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [events, setEvents] = useState<AlertEvent[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [adding, setAdding] = useState(false)
  const [provider, setProvider] = useState<'teams' | 'webhook'>('teams')
  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [everything, setEverything] = useState(true)
  const [chosen, setChosen] = useState<string[]>([])
  const [preview, setPreview] = useState<{ kind: 'teams' | 'webhook'; event: string }>({
    kind: 'teams',
    event: EVENTS[0].id,
  })
  const [sample, setSample] = useState('')

  const load = useCallback(async () => {
    const res = await api.alerts()
    setChannels(res.channels ?? [])
    setEvents(res.events ?? [])
  }, [])

  const run = async (action: () => Promise<unknown>) => {
    setError('')
    setBusy(true)
    try {
      await action()
      await load()
      return true
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That did not work.')
      return false
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    load().catch(() => setError('Alerts could not be loaded.'))
  }, [load])

  const loadSample = (kind: 'teams' | 'webhook', event: string) => {
    setPreview({ kind, event })
    api
      .alertPreview(kind, event)
      .then((res) => setSample(JSON.stringify(res.payload, null, 2)))
      .catch(() => setSample('The example could not be loaded.'))
  }

  const add = async (e: React.FormEvent) => {
    e.preventDefault()
    const ok = await run(async () => {
      const { channel } = await api.saveAlertChannel({
        provider,
        name: name.trim(),
        endpoint_url: address.trim(),
        event_types: everything ? ['*'] : chosen,
        enabled: true,
      })
      await api.testAlert(channel.id)
    })
    if (ok) {
      setAdding(false)
      setName('')
      setAddress('')
    }
  }

  const latest = (ch: AlertChannel) => events.find((e) => e.channel_id === ch.id)

  return (
    <SectionCard
      title="Alerts"
      action={
        canManage &&
        !adding && (
          <button type="button" className={secondaryButton} onClick={() => setAdding(true)}>
            Add channel
          </button>
        )
      }
    >
      {error && (
        <p role="alert" className="mb-4 rounded-md border border-critical-rule bg-critical-tint px-3 py-2 text-sm text-critical">
          {error}
        </p>
      )}

      <div className="grid gap-8 lg:grid-cols-2">
        <div className="min-w-0">
          {adding && (
            <form onSubmit={(e) => void add(e)} className="mb-6 space-y-3 rounded-md bg-paper p-4">
              <label className={labelStyle}>
                Send to
                <select
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as 'teams' | 'webhook')}
                  className={fieldStyle}
                >
                  <option value="teams">Microsoft Teams</option>
                  <option value="webhook">Webhook</option>
                </select>
              </label>
              <label className={labelStyle}>
                Name
                <input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Security operations"
                  className={fieldStyle}
                />
              </label>
              <label className={labelStyle}>
                Address
                <input
                  required
                  type="url"
                  value={address}
                  onChange={(e) => setAddress(e.target.value)}
                  placeholder="https://"
                  className={fieldStyle}
                />
                <span className="mt-1 block text-xs font-normal text-muted">
                  {provider === 'teams'
                    ? 'In Teams, add a workflow to the channel that posts when a webhook request is received, and copy its address.'
                    : 'Numbat sends JSON. The address is encrypted, and is not shown again.'}
                </span>
              </label>
              <fieldset>
                <legend className={labelStyle}>Alerts to send</legend>
                <div className="mt-1.5 flex gap-5 text-sm text-ink-2">
                  <label className="flex items-center gap-2">
                    <input type="radio" name="alert-scope" checked={everything} onChange={() => setEverything(true)} />
                    All of them
                  </label>
                  <label className="flex items-center gap-2">
                    <input type="radio" name="alert-scope" checked={!everything} onChange={() => setEverything(false)} />
                    Only some
                  </label>
                </div>
                {!everything && (
                  <div className="mt-2 space-y-1.5 text-sm text-ink-2">
                    {EVENTS.map((ev) => (
                      <label key={ev.id} className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={chosen.includes(ev.id)}
                          onChange={(e) =>
                            setChosen((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((id) => id !== ev.id)))
                          }
                        />
                        {ev.label}
                      </label>
                    ))}
                  </div>
                )}
              </fieldset>
              <div className="flex items-center gap-4 pt-1">
                <button type="submit" disabled={busy || (!everything && chosen.length === 0)} className={primaryButton}>
                  Add and send a test
                </button>
                <button type="button" className={`text-xs ${linkButton}`} onClick={() => setAdding(false)}>
                  Cancel
                </button>
              </div>
            </form>
          )}

          {channels.length === 0 && !adding && (
            <p className="text-sm text-ink-2">Nobody is being told about problems yet. Add a channel to start.</p>
          )}
          <ul className="divide-y divide-rule text-sm">
            {channels.map((ch) => {
              const last = latest(ch)
              return (
                <li key={ch.id} className="py-4 first:pt-0 last:pb-0">
                  <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                    <div className="min-w-0">
                      <p className="font-medium text-ink">{ch.name}</p>
                      <p className="truncate text-xs text-muted">
                        {ch.provider === 'teams' ? 'Microsoft Teams' : 'Webhook'}
                        {ch.endpoint && `, ${ch.endpoint}`}
                      </p>
                    </div>
                    {canManage && (
                      <div className="flex shrink-0 flex-wrap justify-end gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          className={secondaryButton}
                          aria-label={`Send a test to ${ch.name}`}
                          onClick={() => void run(() => api.testAlert(ch.id))}
                        >
                          Send a test
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          className={dangerButton}
                          aria-label={`Remove ${ch.name}`}
                          onClick={() => void run(() => api.deleteAlertChannel(ch.id))}
                        >
                          Remove
                        </button>
                      </div>
                    )}
                  </div>
                  <p className="mt-1 text-xs text-muted" title={ch.event_types.map(eventLabel).join('\n')}>
                    {ch.event_types.includes('*') ? 'Gets every alert' : `Gets ${ch.event_types.length} kinds of alert`}
                  </p>
                  {ch.problem ? (
                    <p className="mt-1 text-xs text-critical">{ch.problem}</p>
                  ) : (
                    last && (
                      <p className="mt-1 text-xs">
                        <span className="text-muted">Last alert, {formatShortDate(last.created_at)}: </span>
                        <DeliveryStatus item={last} />
                      </p>
                    )
                  )}
                </li>
              )
            })}
          </ul>
        </div>

        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-ink">Recent alerts</h3>
          {events.length === 0 ? (
            <p className="mt-3 text-sm text-ink-2">Nothing has needed an alert.</p>
          ) : (
            <div ref={scrollable('Alerts')} className="mt-3 max-h-96 overflow-y-auto">
          <ul className="divide-y divide-rule text-sm">
              {events.map((ev) => (
                <li key={ev.id} className="py-3 first:pt-0">
                  <div className="flex items-baseline justify-between gap-3">
                    <p className="font-medium text-ink">{ev.title}</p>
                    <span className="shrink-0 text-xs text-muted">{formatShortDate(ev.created_at)}</span>
                  </div>
                  <p className="mt-0.5 text-xs text-ink-2">{ev.summary}</p>
                  <p className="mt-1 text-xs">
                    <span className="text-muted">{ev.channel_name}: </span>
                    <DeliveryStatus item={ev} onRetry={canManage ? () => void run(() => api.retryAlert(ev.id)) : undefined} />
                  </p>
                </li>
              ))}
            </ul>
          </div>
          )}
        </div>
      </div>

      <details className="mt-6 border-t border-rule pt-4 text-sm">
        <summary
          className="w-fit cursor-pointer text-ink-2 hover:text-ink"
          onClick={() => !sample && loadSample(preview.kind, preview.event)}
        >
          Connect your own system
        </summary>
        <div className="mt-3 grid gap-6 lg:grid-cols-2">
          <div>
            <p className="text-ink-2">
              If <code className="text-xs">NUMBAT_ALERT_HMAC_SECRET</code> is set, every request is signed in the{' '}
              <code className="text-xs">X-Numbat-Signature-256</code> header. Check it before acting on an alert:
            </p>
            <pre ref={scrollable('Code that checks a signature')} className="mt-2 overflow-auto rounded-md bg-navy p-3 text-xs leading-relaxed text-on-navy">{PYTHON}</pre>
          </div>
          <div>
            <div className="flex flex-wrap gap-3">
              <select
                aria-label="Format of the example"
                value={preview.kind}
                onChange={(e) => loadSample(e.target.value as 'teams' | 'webhook', preview.event)}
                className={smallButton}
              >
                <option value="teams">Teams card</option>
                <option value="webhook">Webhook JSON</option>
              </select>
              <select
                aria-label="Alert shown in the example"
                value={preview.event}
                onChange={(e) => loadSample(preview.kind, e.target.value)}
                className={smallButton}
              >
                {EVENTS.map((ev) => (
                  <option key={ev.id} value={ev.id}>
                    {ev.label}
                  </option>
                ))}
              </select>
            </div>
            <pre
              ref={scrollable('Example alert')}
              className="mt-2 max-h-64 overflow-auto rounded-md bg-navy p-3 text-xs leading-relaxed text-on-navy"
            >
              {sample}
            </pre>
          </div>
        </div>
      </details>
    </SectionCard>
  )
}
