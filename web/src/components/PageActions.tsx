import type { ReactNode } from 'react'
import { createPortal } from 'react-dom'

/** Buttons for the whole page. They sit beside the page name, which the app draws. */
export function PageActions({ children }: { children: ReactNode }) {
  const slot = document.getElementById('page-actions')
  return slot ? createPortal(children, slot) : <div className="mb-6 flex flex-wrap gap-2">{children}</div>
}
