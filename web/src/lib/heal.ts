import { plural } from './format'
import type { HealJob, HealTask, MaintenanceWindow } from './types'

/** A fix another page has picked out, or one being filled in. */
export interface FixRequest {
  action_type: HealJob['action_type']
  package_id?: string
  package_name?: string
  target_version?: string
  pin_version?: boolean
  download_url?: string
  expected_sha256?: string
  benchmark_fix_id?: string
  cve_id?: string
  maintenance_window_id?: string
  /** Set when the request came from one endpoint. */
  device?: { id: string; hostname: string }
}

export const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

export const GROUPS = ['canary', 'pilot', 'broad'] as const
export const GROUP_NAME: Record<string, string> = { canary: 'Canary', pilot: 'Pilot', broad: 'Everyone else' }

export type Outcome = 'failed' | 'stopped' | 'offline' | 'running' | 'checking' | 'unproven' | 'done' | 'waiting' | 'not-needed' | 'read-only'

export const OUTCOME: Record<Outcome, string> = {
  failed: 'Failed',
  stopped: 'Stopped before it ran',
  offline: 'Never checked in',
  running: 'Running now',
  checking: 'Changed, checking it worked',
  unproven: 'Ran, but nothing shows a change',
  done: 'Changed and confirmed',
  waiting: 'Not run yet',
  'not-needed': 'Did not need it',
  'read-only': 'Left alone, read-only',
}

export function outcomeOf(t: HealTask): Outcome {
  switch (t.status) {
    case 'succeeded':
      if (t.verification_status === 'verified') return 'done'
      if (t.verification_status === 'unverifiable') return 'unproven'
      return t.verification_status === 'not_effective' ? 'failed' : 'checking'
    case 'failed':
    case 'timed_out':
    case 'rejected_signature':
    case 'rejected_replay':
    case 'rejected_device_mismatch':
      return 'failed'
    case 'halted':
      return 'stopped'
    case 'expired_offline':
      return 'offline'
    case 'dispatched':
      return 'running'
    case 'skipped_not_applicable':
      return 'not-needed'
    case 'skipped_readonly':
    case 'rejected_readonly':
      return 'read-only'
  }
  return 'waiting'
}

/** What an endpoint said, or what Numbat found out about it. */
export const taskDetail = (t: HealTask) => capital(t.error_message || t.verification_detail || t.output || '')

/** The endpoints a job would change or has changed. */
export const changes = (job: HealJob) => job.tasks.filter((t) => !['not-needed', 'read-only'].includes(outcomeOf(t)))

export function countOutcomes(tasks: HealTask[]): Array<[Outcome, number]> {
  const n = {} as Record<Outcome, number>
  for (const t of tasks) n[outcomeOf(t)] = (n[outcomeOf(t)] ?? 0) + 1
  return (Object.keys(OUTCOME) as Outcome[]).filter((o) => n[o]).map((o) => [o, n[o]])
}

export function nextGroup(job: HealJob): string | undefined {
  const at = job.target_rings.indexOf(job.current_ring)
  return job.target_rings.slice(at + 1).find((g) => job.tasks.some((t) => t.ring === g && t.status === 'pending_approval'))
}

const app = (name?: string, id?: string) => name || id || 'an app'

/** Says what a fix does, such as "Updates 7-Zip to version 24.09 or newer". */
export function whatItDoes(f: Pick<FixRequest, 'action_type' | 'package_id' | 'package_name' | 'target_version' | 'pin_version'>): string {
  const name = app(f.package_name, f.package_id)
  switch (f.action_type) {
    case 'winget_upgrade':
      if (!f.target_version) return `Updates ${name} to the newest version`
      return `Updates ${name} to version ${f.target_version}${f.pin_version ? '' : ' or newer'}`
    case 'app_uninstall':
      return `Removes ${name}`
    case 'msi_install':
      return `Installs ${name}`
    default:
      return 'Changes a Windows setting'
  }
}

export function when(iso?: string): string {
  if (!iso) return ''
  return new Date(iso).toLocaleString('en-AU', { weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })
}

const DAY_NAMES: Record<string, string> = {
  Mon: 'Monday', Tue: 'Tuesday', Wed: 'Wednesday', Thu: 'Thursday', Fri: 'Friday', Sat: 'Saturday', Sun: 'Sunday',
}
export const DAYS = Object.keys(DAY_NAMES)
export const hourName = (h: number) => (h === 0 ? 'midnight' : h === 12 ? 'midday' : `${h % 12} ${h < 12 ? 'am' : 'pm'}`)
export const list = (items: string[]) => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`)
const zoneName = (tz: string) => (tz === 'UTC' ? 'UTC' : `${(tz.split('/').pop() ?? tz).replace(/_/g, ' ')} time`)

/** Says when a window is open, such as "Tuesday and Thursday, 10 pm to 5 am the next day, Sydney time". */
export function windowTimes(w: Pick<MaintenanceWindow, 'days' | 'start_hour' | 'end_hour' | 'timezone'>): string {
  const days = w.days.length === 7 ? 'Every day' : list(DAYS.filter((d) => w.days.includes(d)).map((d) => DAY_NAMES[d]))
  const hours =
    w.start_hour === w.end_hour
      ? `for 24 hours from ${hourName(w.start_hour)}`
      : `${hourName(w.start_hour)} to ${hourName(w.end_hour)}${w.end_hour < w.start_hour ? ' the next day' : ''}`
  return `${days}, ${hours}, ${zoneName(w.timezone)}`
}

/** Says what an approved fix is waiting for. The server's reason is a clause, such as "every maintenance window is turned off". */
export function heldText(reason: string, opensAt: string | undefined, lead: string): string {
  if (!opensAt) return `It cannot start, because ${reason}.`
  return capital(`${lead}${reason}, which opens ${when(opensAt)}.`)
}

export const endpoints = (n: number) => plural(n, 'endpoint')

/** For a list of work: what is already happening about it. */
export const FIX_STATUS: Record<string, string> = {
  pending_approval: 'Waiting for approval',
  in_progress: 'Fix under way',
  ring_completed: 'Fix under way',
  paused: 'Fix paused',
  halted: 'Fix stopped after failures',
}
