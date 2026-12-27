import { ChevronDown } from 'lucide-react'
import { useId, useRef } from 'react'
import { button } from './styles'

export interface DownloadChoice {
  label: string
  /** Either an address to download from, or something to do. */
  href?: string
  go?: () => void
}

/** One button for anything that comes in more than one format. */
export function DownloadMenu({ label = 'Download', choices, disabled }: { label?: string; choices: DownloadChoice[]; disabled?: boolean }) {
  const id = useId()
  const opener = useRef<HTMLButtonElement>(null)
  const menu = useRef<HTMLDivElement>(null)
  // The browser draws an open menu above everything else, so it has to be told where its button is.
  const place = () => {
    const at = opener.current?.getBoundingClientRect()
    if (!at || !menu.current) return
    const width = document.documentElement.clientWidth
    menu.current.style.top = `${at.bottom + window.scrollY + 4}px`
    // Under the button, or pulled back from whichever edge it would cross. 288 is its width.
    menu.current.style.left = `${Math.max(8, Math.min(at.right > width / 2 ? at.right - 288 : at.left, width - 296))}px`
  }
  const item = 'block w-full rounded-md px-3 py-2 text-left text-sm text-ink hover:bg-accent-tint'
  return (
    <>
      <button ref={opener} type="button" disabled={disabled} popoverTarget={id} className={button}>
        {label} <ChevronDown aria-hidden className="h-4 w-4 text-muted" />
      </button>
      <div
        ref={menu}
        id={id}
        popover="auto"
        onBeforeToggle={place}
        onClick={() => menu.current?.hidePopover?.()}
        className="absolute bottom-auto right-auto m-0 w-72 rounded-lg border border-rule bg-surface p-1.5 shadow-float"
      >
        {choices.map((c) =>
          c.href ? (
            <a key={c.label} href={c.href} className={item}>{c.label}</a>
          ) : (
            <button key={c.label} type="button" onClick={c.go} className={item}>{c.label}</button>
          ),
        )}
      </div>
    </>
  )
}
