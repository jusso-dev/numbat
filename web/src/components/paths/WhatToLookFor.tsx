import { useState } from 'react'
import { api, formatShortDate } from '../../lib/api'
import type { AttackPathPolicy, AttackPathProfile, Principal } from '../../lib/types'
import { button, field, primary, reason } from './PathDetail'
import { dangerButton } from '../styles'

type Toggle = { [K in keyof AttackPathPolicy]: AttackPathPolicy[K] extends boolean ? K : never }[keyof AttackPathPolicy]

const KINDS: Array<[Toggle, string]> = [
  ['include_os_patch_sla_paths', 'Missing critical updates'],
  ['include_eol_paths', 'Software that no longer gets security fixes'],
  ['include_admin_sprawl_paths', 'Everyday and service accounts with administrator rights'],
  ['include_laps_reuse_paths', 'One account that is an administrator of several endpoints'],
  ['include_ransomware_blindspot_paths', 'Endpoints that would not stop ransomware'],
  ['include_hardware_stale_paths', 'Secure Boot or TPM off, and agents that have stopped reporting'],
  ['include_lan_db_paths', 'Databases that any machine on the network can reach'],
  ['include_shadow_lan_paths', 'Devices on the network that nobody manages'],
  ['include_tls_web_paths', 'Weak certificates and missing security headers on websites'],
  ['include_aitm_mfa_paths', 'Accounts that phishing could take over'],
  ['include_spn_paths', 'Apps whose secret could take over Microsoft 365'],
  ['include_intune_drift_paths', 'Devices where Intune and the agent disagree'],
]

/** Which kinds of attack path to look for, and checks that run on a schedule. */
export function WhatToLookFor({ policy, schedules, principal, onChanged }: { policy: AttackPathPolicy; schedules: AttackPathProfile[]; principal: Principal; onChanged: () => Promise<void> }) {
  const [draft, setDraft] = useState(policy)
  const [notice, setNotice] = useState<{ text: string; good: boolean } | null>(null)
  const canManage = principal.permissions.includes('settings:manage')
  const canScan = principal.permissions.includes('scans:run')
  const attempt = async (done: string, work: () => Promise<unknown>) => {
    setNotice(null)
    try {
      await work()
      await onChanged()
      setNotice({ text: done, good: true })
    } catch (e) {
      setNotice({ text: reason(e), good: false })
    }
  }

  return (
    <div className="grid items-start gap-6 text-sm text-ink-2 xl:grid-cols-2">
      <form
        className="panel p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void attempt('Saved.', () => api.updateAttackPathPolicy(draft))
        }}
      >
        <fieldset disabled={!canManage}>
          <legend className="float-left mb-1 w-full text-base font-semibold text-ink">Look for</legend>
          <p className="clear-both text-ink-2">Numbat always looks for flaws, open ports and weak sign-in that lead from the internet to something important. Leave the rest on unless something else covers it.</p>
          <div className="mt-4 space-y-2">
            {KINDS.map(([key, label]) => (
              <label key={key} className="flex items-center gap-2">
                <input type="checkbox" checked={draft[key]} onChange={(e) => setDraft({ ...draft, [key]: e.target.checked })} />
                {label}
              </label>
            ))}
          </div>
          <label className="mt-6 block max-w-sm font-medium text-ink">
            Send an alert about new paths that are
            <select
              value={draft.min_risk_alert_threshold >= 85 ? 85 : 65}
              onChange={(e) => setDraft({ ...draft, min_risk_alert_threshold: Number(e.target.value) })}
              className={`${field} font-normal`}
            >
              <option value={85}>Critical</option>
              <option value={65}>Critical or high</option>
            </select>
          </label>
          {canManage && <button type="submit" className={`mt-6 ${primary}`}>Save</button>}
        </fieldset>
      </form>

      <section className="panel p-5">
        <h3 className="text-base font-semibold text-ink">Scheduled checks</h3>
        <p className="mt-1 text-ink-2">A scheduled check scans the addresses you give it, and then looks for attack paths again. It sends an alert when there are more critical paths than you allow.</p>
        {schedules.length > 0 && (
          <ul className="mt-4 divide-y divide-rule border-y border-rule">
            {schedules.map((s) => (
              <li key={s.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 py-3">
                <div className="min-w-0">
                  <p className="font-medium text-ink">{s.name}</p>
                  <p className="mt-0.5 break-words">
                    {[s.external_target, s.lan_cidr, s.owasp_url, s.sync_m365 ? 'Microsoft 365' : ''].filter(Boolean).join(', ') || 'What Numbat already knows'}
                  </p>
                  <p className="mt-0.5 text-xs text-muted">
                    {s.auto_run ? `Every ${s.interval_hours} hours` : 'Not on a schedule'}
                    {s.max_critical_paths ? `. Alerts above ${s.max_critical_paths} critical paths` : ''}
                    {s.last_run_at ? `. Last ran ${formatShortDate(s.last_run_at)}` : ''}
                  </p>
                </div>
                {canScan && (
                  <button type="button" aria-label={`Delete ${s.name}`} onClick={() => void attempt('Deleted.', () => api.deleteAttackPathProfile(s.id))} className={dangerButton}>
                    Delete
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {canScan && <NewSchedule onSave={(s) => attempt('Added.', () => api.saveAttackPathProfile(s))} />}
      </section>
      {notice && <p role="status" className={notice.good ? 'text-ink' : 'text-critical'}>{notice.text}</p>}
    </div>
  )
}

function NewSchedule({ onSave }: { onSave: (s: Parameters<typeof api.saveAttackPathProfile>[0]) => Promise<void> }) {
  const [open, setOpen] = useState(false)
  if (!open) return <button type="button" onClick={() => setOpen(true)} className={`mt-4 ${button}`}>Add a scheduled check</button>
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        const f = new FormData(e.currentTarget)
        const text = (name: string) => String(f.get(name) ?? '').trim()
        void onSave({
          name: text('name'),
          external_target: text('external'),
          lan_cidr: text('lan'),
          owasp_url: text('web'),
          sync_m365: f.get('m365') !== null,
          auto_run: true,
          interval_hours: Number(text('hours')),
          max_critical_paths: Number(text('critical')),
        }).then(() => setOpen(false))
      }}
      className="mt-4 space-y-4 rounded-lg border border-rule bg-paper p-4"
    >
      <label className="block font-medium text-ink">Name<input name="name" required className={`${field} font-normal`} /></label>
      <div className="grid gap-4 sm:grid-cols-2">
        <label className="font-medium text-ink">Address to scan from outside<input name="external" placeholder="portal.example.gov.au" className={`${field} font-normal`} /></label>
        <label className="font-medium text-ink">Network range<input name="lan" placeholder="10.20.0.0/24" className={`${field} font-normal`} /></label>
        <label className="font-medium text-ink">Website<input name="web" type="url" placeholder="https://portal.example.gov.au" className={`${field} font-normal`} /></label>
        <label className="font-medium text-ink">
          How often?
          <select name="hours" defaultValue="24" className={`${field} font-normal`}>
            <option value="6">Every 6 hours</option>
            <option value="24">Every day</option>
            <option value="168">Every week</option>
          </select>
        </label>
        <label className="font-medium text-ink">Alert above this many critical paths<input name="critical" type="number" min={1} defaultValue={5} className={`${field} font-normal`} /></label>
        <label className="flex items-center gap-2 self-end pb-2"><input name="m365" type="checkbox" /> Read Microsoft 365 again too</label>
      </div>
      <div className="flex gap-3">
        <button type="submit" className={primary}>Add</button>
        <button type="button" onClick={() => setOpen(false)} className={button}>Cancel</button>
      </div>
    </form>
  )
}
