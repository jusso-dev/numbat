import { useCallback, useMemo, useSyncExternalStore } from 'react'

/**
 * What a page shows is kept in the address: which page, which tab, what is searched for and what is open. So a link, a
 * refresh and the back button all do what people expect.
 */

/** Goes up when a page is opened, even the one already showing, so that it starts afresh. */
let visit = 0
let path = window.location.pathname
const watching = new Set<() => void>()
const tell = () => watching.forEach((f) => f())

function moved() {
  if (window.location.pathname !== path) {
    path = window.location.pathname
    visit++
  }
  tell()
}
function watch(f: () => void) {
  if (watching.size === 0) window.addEventListener('popstate', moved)
  watching.add(f)
  return () => {
    watching.delete(f)
    if (watching.size === 0) window.removeEventListener('popstate', moved)
  }
}

type Params = Record<string, string>
const withParams = (to: string, params: Params) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '')).toString()
  return q ? `${to}?${q}` : to
}

/** Opens a page. The back button returns to what was showing before. */
export function openAddress(to: string, params: Params = {}) {
  const next = withParams(to, params)
  if (next === window.location.pathname + window.location.search) window.history.replaceState(null, '', next)
  else window.history.pushState(null, '', next)
  path = to
  visit++
  tell()
  window.scrollTo(0, 0)
}

/** Shows something else on this page, in a way that the back button undoes. */
export function openHere(params: Params) {
  window.history.pushState(null, '', withParams(window.location.pathname, params))
  tell()
  window.scrollTo(0, 0)
}

export function useAddress(): { path: string; visit: number } {
  const now = useSyncExternalStore(watch, () => `${visit} ${window.location.pathname}`)
  return useMemo(() => ({ path: now.slice(now.indexOf(' ') + 1), visit: Number(now.slice(0, now.indexOf(' '))) }), [now])
}

function change(params: Params, startAgain = false) {
  const q = new URLSearchParams(startAgain ? '' : window.location.search)
  for (const [name, value] of Object.entries(params)) {
    if (value) q.set(name, value)
    else q.delete(name)
  }
  const text = q.toString()
  window.history.replaceState(null, '', window.location.pathname + (text ? `?${text}` : ''))
  tell()
}

/** Like useState, but the value is in the address. The usual value is left out of it. */
export function useParam<T extends string = string>(name: string, usual: NoInfer<T>): [T, (value: T) => void] {
  const value = useSyncExternalStore(watch, () => new URLSearchParams(window.location.search).get(name)) as T | null
  const set = useCallback((v: T) => change({ [name]: v === usual ? '' : v }), [name, usual])
  return [value ?? usual, set]
}

/** The chosen tab. Changing it drops what was searched for on the one before. */
export function useTab<T extends string>(first: T, all: readonly T[]): [T, (tab: T) => void] {
  const [value] = useParam<T>('tab', first)
  const set = useCallback((tab: T) => change({ tab: tab === first ? '' : tab }, true), [first])
  return [all.includes(value) ? value : first, set]
}

type Filters = Record<string, string | boolean>

/** Several filters at once. Pass a constant for what they usually are. */
export function useFilters<T extends Filters>(usual: T): [T, (part: Partial<T>) => void] {
  const search = useSyncExternalStore(watch, () => window.location.search)
  const value = useMemo(() => {
    const q = new URLSearchParams(search)
    return Object.fromEntries(
      Object.entries(usual).map(([k, was]) => {
        const v = q.get(k)
        return [k, v === null ? was : typeof was === 'boolean' ? v === 'yes' : v === 'any' ? '' : v]
      }),
    ) as T
  }, [search, usual])
  const set = useCallback(
    (part: Partial<T>) =>
      change(Object.fromEntries(Object.entries(part).map(([k, v]) => [k, v === usual[k] ? '' : typeof v === 'boolean' ? 'yes' : String(v) || 'any']))),
    [usual],
  )
  return [value, set]
}
