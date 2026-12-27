import { LogOut } from 'lucide-react'
import type { Principal } from '../lib/types'
import { button } from './styles'

const initials = (name: string) => {
  const parts = name.trim().split(/\s+/)
  return ((parts[0]?.[0] ?? '') + (parts.length > 1 ? (parts[parts.length - 1][0] ?? '') : '')).toUpperCase() || '?'
}

/** Who is signed in, and the way out. The browser closes it on Escape or a click elsewhere. */
export function AccountMenu({ principal, onSignOut }: { principal: Principal; onSignOut: () => void }) {
  return (
    <>
      <button
        type="button"
        popoverTarget="account"
        title={principal.display_name}
        className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-on-navy-2 text-xs font-semibold text-navy hover:bg-on-navy focus-visible:outline-on-navy"
      >
        <span aria-hidden>{initials(principal.display_name)}</span>
        <span className="sr-only">Account: {principal.display_name}</span>
      </button>
      <div
        id="account"
        popover="auto"
        role="group"
        aria-label="Account"
        className="fixed bottom-auto left-auto right-3 top-16 m-0 w-72 rounded-lg border border-rule bg-surface p-4 text-sm text-ink-2 shadow-float sm:right-5"
      >
        <p className="font-semibold text-ink">{principal.display_name}</p>
        <p className="mt-0.5 break-all">{principal.email}</p>
        <p className="mt-0.5 capitalize text-muted">{principal.role}</p>
        <button type="button" onClick={onSignOut} className={`mt-4 w-full ${button}`}>
          <LogOut aria-hidden className="h-4 w-4" /> Sign out
        </button>
      </div>
    </>
  )
}
