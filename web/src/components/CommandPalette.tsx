import { useEffect, useId, useRef, useState } from 'react'
import { Search } from 'lucide-react'
import { api } from '../lib/api'
import type { GlobalSearchHit } from '../lib/types'
import { StatusBadge, severityTone } from './ui'

const GROUPS: Record<GlobalSearchHit['type'], string> = {
  device: 'Endpoints',
  vulnerability: 'Vulnerabilities',
  attack_path: 'Attack paths',
  choke_point: 'What breaks attack paths',
  heal_job: 'Fixes',
}

interface Choice {
  key: string
  group: string
  title: string
  detail?: string
  severity?: string
  go: () => void
}

interface Props {
  pages: Array<{ id: string; label: string }>
  onClose: () => void
  onOpenPage: (page: string) => void
  onOpenResult: (hit: GlobalSearchHit) => void
}

/** Finds a page, an endpoint, a CVE, an attack path or a fix, and opens it. */
export function CommandPalette({ open, ...props }: Props & { open: boolean }) {
  return open ? <Finder {...props} /> : null
}

function Finder({ pages, onClose, onOpenPage, onOpenResult }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const list = useRef<HTMLDivElement>(null)
  const id = useId()
  const [query, setQuery] = useState('')
  const [found, setFound] = useState<{ for: string; hits: GlobalSearchHit[]; failed?: boolean } | null>(null)
  const [at, setAt] = useState(0)
  const q = query.trim()

  useEffect(() => {
    dialog.current?.showModal()
  }, [])
  useEffect(() => {
    setAt(0)
    if (q.length < 2) return
    let current = true
    const wait = setTimeout(() => {
      api.search(q).then(
        (res) => current && setFound({ for: q, hits: res.results ?? [] }),
        () => current && setFound({ for: q, hits: [], failed: true }),
      )
    }, 140)
    return () => {
      current = false
      clearTimeout(wait)
    }
  }, [q])

  const ready = found?.for === q
  const choices: Choice[] = [
    ...pages
      .filter((p) => p.label.toLowerCase().includes(q.toLowerCase()))
      .map((p) => ({ key: p.id, group: 'Pages', title: p.label, go: () => onOpenPage(p.id) })),
    ...(q.length >= 2 ? (found?.hits ?? []) : []).map((h) => ({
      key: `${h.type}-${h.id}`,
      group: GROUPS[h.type],
      title: h.title,
      detail: h.subtitle,
      severity: h.severity,
      go: () => onOpenResult(h),
    })),
  ]
  const chosen = Math.min(at, choices.length - 1)
  const pick = (c: Choice) => {
    onClose()
    c.go()
  }
  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: 'nearest' })
  }, [chosen])

  return (
    <dialog
      ref={dialog}
      aria-label="Search"
      onClose={onClose}
      onClick={(e) => e.target === dialog.current && onClose()}
      className="mx-auto mt-[10vh] w-[calc(100%-2rem)] max-w-2xl overflow-hidden rounded-xl border border-rule bg-surface p-0 text-ink shadow-float backdrop:bg-navy/60"
    >
      <div className="flex items-center gap-3 border-b border-rule px-4">
        <Search aria-hidden className="h-4 w-4 shrink-0 text-muted" />
        <input
          autoFocus
          role="combobox"
          aria-label="Search Numbat"
          aria-expanded="true"
          aria-controls={id}
          aria-activedescendant={chosen >= 0 ? `${id}-${chosen}` : undefined}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0
            if (step) {
              e.preventDefault()
              setAt((chosen + step + choices.length) % Math.max(choices.length, 1))
            } else if (e.key === 'Enter' && choices[chosen]) {
              e.preventDefault()
              pick(choices[chosen])
            }
          }}
          placeholder="Endpoint, software, CVE or attack path"
          className="min-w-0 flex-1 bg-transparent py-3.5 text-base outline-none placeholder:text-muted"
        />
        <kbd className="shrink-0 font-sans text-xs text-muted">Esc</kbd>
      </div>
      <div ref={list} id={id} role="listbox" aria-label="Results" className="max-h-[60vh] overflow-y-auto p-2 empty:hidden">
        {choices.map((c, i) => (
          <div key={c.key}>
            {c.group !== choices[i - 1]?.group && <p className={`px-3 pb-1 text-xs font-semibold text-muted ${i === 0 ? 'pt-2' : 'pt-4'}`}>{c.group}</p>}
            <div
              id={`${id}-${i}`}
              role="option"
              aria-selected={i === chosen}
              onMouseMove={() => setAt(i)}
              onClick={() => pick(c)}
              className={`flex cursor-pointer items-center justify-between gap-4 rounded-md px-3 py-2 text-sm ${i === chosen ? 'bg-accent-tint' : ''}`}
            >
              <span className="min-w-0">
                <span className="block font-medium text-ink">{c.title}</span>
                {c.detail && <span className="block truncate text-ink-2">{c.detail}</span>}
              </span>
              {c.severity && <StatusBadge tone={severityTone(c.severity)}>{c.severity.charAt(0).toUpperCase() + c.severity.slice(1)}</StatusBadge>}
            </div>
          </div>
        ))}
      </div>
      <p role="status" className="px-5 pb-4 pt-2 text-sm text-ink-2 empty:hidden">
        {q.length >= 2 && !ready ? 'Searching' : ready && found.failed ? 'The search did not work. Try again.' : q && choices.length === 0 ? 'Nothing matches.' : ''}
      </p>
    </dialog>
  )
}
