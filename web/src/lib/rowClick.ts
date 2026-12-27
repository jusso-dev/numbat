import type { MouseEvent } from 'react'

/** Lets a click anywhere on a row do what its main button does. Links, controls and selected text are left alone. */
export const rowClick = (go: () => void) => (e: MouseEvent) => {
  if ((e.target as Element).closest('a, button, input, select, label, summary')) return
  if (window.getSelection()?.toString()) return
  go()
}
