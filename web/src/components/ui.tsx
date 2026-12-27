import type { ReactNode } from 'react'

/** How serious something is, or how it went: a coloured square and a word. */
export function StatusBadge({
  tone,
  children,
}: {
  tone: 'green' | 'red' | 'amber' | 'blue' | 'slate'
  children: ReactNode
}) {
  const [text, mark] = {
    green: ['text-ink-2', 'bg-good-mark'],
    red: ['font-semibold text-critical', 'bg-critical'],
    amber: ['font-semibold text-warning', 'bg-warning-mark'],
    blue: ['text-ink-2', 'bg-accent'],
    slate: ['text-ink-2', 'bg-rule-strong'],
  }[tone]
  return (
    <span className={`inline-flex items-center gap-2 whitespace-nowrap text-sm ${text}`}>
      <span aria-hidden className={`h-2.5 w-2.5 shrink-0 ${mark}`} />
      {children}
    </span>
  )
}

export function severityTone(sev: string): 'red' | 'amber' | 'blue' | 'slate' | 'green' {
  switch (sev.toLowerCase()) {
    case 'critical':
    case 'extreme':
    case 'fail':
    case 'overdue':
    case 'halted':
    case 'failed':
    case 'rejected':
    case 'timed_out':
    case 'rejected_signature':
    case 'rejected_device_mismatch':
    case 'rejected_replay':
    case 'noncompliant':
      return 'red'
    case 'high':
    case 'warning':
    case 'partial':
    case 'due_soon':
    case 'pending':
    case 'pending_approval':
    case 'monitor':
    case 'expired_offline':
    case 'rejected_readonly':
      return 'amber'
    case 'medium':
    case 'in_progress':
    case 'queued':
    case 'dispatched':
    case 'dry_run_planned':
    case 'dry_run_ready':
      return 'blue'
    case 'pass':
    case 'healthy':
    case 'compliant':
    case 'succeeded':
    case 'completed':
    case 'approved':
    case 'enforce':
    case 'within_sla':
    case 'remediated':
    case 'enabled':
      return 'green'
    default:
      return 'slate'
  }
}

/** A titled panel. `flush` leaves the inside unpadded, for a list or table that runs to the edges. */
export function SectionCard({
  title,
  subtitle,
  action,
  children,
  flush = false,
  className = '',
}: {
  title: string
  subtitle?: string
  action?: ReactNode
  children: ReactNode
  flush?: boolean
  className?: string
}) {
  return (
    <section className={`panel min-w-0 ${className}`}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-rule px-5 py-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-ink">{title}</h2>
          {subtitle && <p className="mt-0.5 text-sm text-muted">{subtitle}</p>}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </div>
      <div className={flush ? '' : 'p-5'}>{children}</div>
    </section>
  )
}
