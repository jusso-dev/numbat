import { useState } from 'react'

export interface TrendPoint {
  label: string
  value: number
  /** When it was measured, in milliseconds. */
  at: number
}

const DAY = 24 * 60 * 60 * 1000

/** What to compare the current value with: a week ago, or the oldest value when there is less than a week of history. */
function comparison(points: TrendPoint[]): { from: TrendPoint; when: string } {
  const now = points[points.length - 1].at
  const weekOld = points.filter((p) => now - p.at >= 6.5 * DAY)
  if (weekOld.length === 0) return { from: points[0], when: `on ${points[0].label}` }
  const from = weekOld[weekOld.length - 1]
  return { from, when: now - from.at <= 8.5 * DAY ? 'a week ago' : `on ${from.label}` }
}

const W = 120
const H = 32
const PAD = 4
const number = new Intl.NumberFormat('en-AU')

/** A small line of recent values. Hover, or use the arrow keys, to read each one. */
function Sparkline({ points, name }: { points: TrendPoint[]; name: string }) {
  const [at, setAt] = useState<number | null>(null)
  const values = points.map((p) => p.value)
  const low = Math.min(...values)
  const span = Math.max(...values) - low || 1
  const x = (i: number) => PAD + (i / (points.length - 1)) * (W - 2 * PAD)
  const y = (v: number) => H - PAD - ((v - low) / span) * (H - 2 * PAD)
  const last = points.length - 1
  const active = at ?? last

  const pick = (e: React.PointerEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect()
    const i = Math.round((((e.clientX - box.left) / box.width) * W - PAD) / ((W - 2 * PAD) / last))
    setAt(Math.max(0, Math.min(last, i)))
  }

  return (
    <div className="relative w-32 shrink-0">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={`${name} over time: ${points.map((p) => `${p.label} ${number.format(p.value)}`).join(', ')}`}
        tabIndex={0}
        className="h-10 w-full overflow-visible rounded"
        preserveAspectRatio="none"
        onPointerMove={pick}
        onPointerLeave={() => setAt(null)}
        onBlur={() => setAt(null)}
        onKeyDown={(e) => {
          const step = e.key === 'ArrowLeft' ? -1 : e.key === 'ArrowRight' ? 1 : 0
          if (step) {
            e.preventDefault()
            setAt(Math.max(0, Math.min(last, active + step)))
          }
        }}
      >
        <polyline
          points={points.map((p, i) => `${x(i)},${y(p.value)}`).join(' ')}
          fill="none"
          className="stroke-rule-field"
          strokeWidth="2"
          strokeLinejoin="miter"
          strokeLinecap="square"
          vectorEffect="non-scaling-stroke"
        />
        {/* A zero-length line keeps the marker square when the drawing is stretched. */}
        <line
          x1={x(active)}
          x2={x(active)}
          y1={y(values[active])}
          y2={y(values[active])}
          className="stroke-accent"
          strokeWidth="8"
          strokeLinecap="square"
          vectorEffect="non-scaling-stroke"
        />
      </svg>
      <p className="absolute right-0 top-full whitespace-nowrap text-xs text-muted" aria-live="polite">
        {at !== null && `${points[at].label}: ${number.format(points[at].value)}`}
      </p>
    </div>
  )
}

/** One headline number, how it has moved, and whether that is good. */
export function StatTile({
  label,
  value,
  note,
  trend,
  onOpen,
}: {
  label: string
  value: string
  note?: string
  /** Oldest first, ending with the current value. Lower is better. */
  trend?: TrendPoint[]
  onOpen: () => void
}) {
  const points = trend && trend.length > 1 ? trend : null
  const base = points && comparison(points)
  const change = points && base ? points[points.length - 1].value - base.from.value : 0
  return (
    <div className="min-w-0 px-5 py-4">
      <button type="button" onClick={onOpen} className="text-left text-sm font-medium text-ink-2 hover:text-accent hover:underline">
        {label}
      </button>
      <div className="mt-1.5 flex items-center justify-between gap-4">
        <p className="whitespace-nowrap text-3xl font-semibold leading-10 text-ink">{value}</p>
        {points && <Sparkline points={points} name={label} />}
      </div>
      {base && (
        <p className={`mt-1 text-xs ${change < 0 ? 'text-good' : change > 0 ? 'text-critical' : 'text-muted'}`}>
          {change === 0
            ? `The same as ${base.when}`
            : `${number.format(Math.abs(change))} ${change < 0 ? 'fewer' : 'more'} than ${base.when}`}
        </p>
      )}
      {note && <p className="mt-1 text-xs text-muted">{note}</p>}
    </div>
  )
}
