import { useState, type ReactNode } from 'react'
import { formatNumber } from '../lib/format'
import { button } from './styles'

/** The first part of a long list, and a button that shows the rest. It shows everything while something past `first` is in use: pass how far down that is. */
export function useCapped<T>(items: T[], first = 10, reach = 0): [T[], ReactNode] {
  const [all, setAll] = useState(false)
  if (all || reach > first || items.length <= first) return [items, null]
  return [
    items.slice(0, first),
    <button key="more" type="button" onClick={() => setAll(true)} className={`mt-4 ${button}`}>
      Show all {formatNumber(items.length)}
    </button>,
  ]
}
