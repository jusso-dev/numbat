import { ChevronRight } from 'lucide-react'
import type { ReactNode } from 'react'

/** The arrow and name at the start of a row that opens. */
export function OpenButton({ open, onClick, label, children }: { open: boolean; onClick: () => void; label: string; children: ReactNode }) {
  return (
    <button type="button" aria-expanded={open} aria-label={label} onClick={onClick} className="flex items-start gap-2 text-left font-medium text-ink">
      <ChevronRight aria-hidden className={`mt-0.5 h-4 w-4 shrink-0 text-muted transition-transform ${open ? 'rotate-90' : ''}`} />
      {children}
    </button>
  )
}
