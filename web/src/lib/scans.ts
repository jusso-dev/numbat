import { formatNumber } from './format'
import type { ScanFinding, ScanRun, ScanSchedule } from './types'

export type ScanKind = ScanRun['scan_type']

export const KINDS: Record<ScanKind, { title: string; what: string; checks: string; label: string; example: string }> = {
  external: {
    title: 'From the internet',
    what: 'A host on the internet',
    checks: 'Open ports, its certificate and encryption, and whether anyone can send email as its domain.',
    label: 'Name or address',
    example: 'portal.agency.gov.au',
  },
  owasp: {
    title: 'Websites',
    what: 'A website',
    checks: 'Missing protections, weak cookies, and files that should not be public. It only opens pages.',
    label: 'Address',
    example: 'https://www.agency.gov.au',
  },
  lan: {
    title: 'On your network',
    what: 'A local network',
    checks: 'Which machines answer, what each one offers to the others, and which of them nobody has enrolled.',
    label: 'Network',
    example: '192.168.1.0/24',
  },
}
export const KIND_ORDER: ScanKind[] = ['external', 'owasp', 'lan']

export const REPEATS: Array<[number, string]> = [
  [0, 'Only when asked'],
  [24, 'Every day'],
  [24 * 7, 'Every week'],
  [24 * 30, 'Every month'],
]
export const repeatName = (hours: number) => REPEATS.find(([h]) => h === hours)?.[1] ?? `Every ${formatNumber(hours)} hours`

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
export const SEVERITY_ORDER = [...SEVERITIES, 'info']
export const bySeverity = (a: ScanFinding, b: ScanFinding) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)

/** Counts problems by severity, such as "2 high, 1 low". Things that are only good to know are left out. */
export function countProblems(findings: ScanFinding[]): string {
  const said = SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0)
  return said.map(([s, n]) => `${formatNumber(n)} ${s}`).join(', ')
}

export interface Target {
  kind: ScanKind
  target: string
  run?: ScanRun
  schedule?: ScanSchedule
}

const weight = (t: Target) => {
  const n = (s: string) => t.run?.findings.filter((f) => f.severity === s).length ?? 0
  return n('critical') * 1e6 + n('high') * 1e4 + n('medium') * 100 + n('low')
}

/** Joins scans and schedules into one list of targets, the ones with the most serious problems first. */
export function targetsOf(scans: ScanRun[], schedules: ScanSchedule[]): Target[] {
  const all = new Map<string, Target>()
  const at = (kind: ScanKind, target: string) => {
    const key = `${kind}|${target.toLowerCase()}`
    const found = all.get(key) ?? { kind, target }
    all.set(key, found)
    return found
  }
  for (const run of scans) at(run.scan_type, run.target).run = run
  for (const s of schedules) at(s.scan_type, s.target).schedule = s
  return [...all.values()].sort((a, b) => weight(b) - weight(a) || a.target.localeCompare(b.target))
}
