import { fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../lib/api'
import type { GlobalSearchHit } from '../lib/types'
import { CommandPalette } from './CommandPalette'

const pages = [
  { id: 'dashboard', label: 'Overview' },
  { id: 'attack-paths', label: 'Attack paths' },
  { id: 'audit', label: 'Audit log' },
]
const hits: GlobalSearchHit[] = [
  { type: 'device', id: 'dev-1', title: 'SYD-EXEC-LT04', subtitle: 'Windows 11 Enterprise, 10.42.10.21', target_page: 'devices' },
  { type: 'vulnerability', id: 'CVE-2024-7971', title: 'CVE-2024-7971, Google Chrome', subtitle: 'V8 type confusion, on 3 endpoints', severity: 'high', target_page: 'vulnerabilities', filter_query: 'CVE-2024-7971' },
]

const show = () => {
  const on = { onClose: vi.fn(), onOpenPage: vi.fn(), onOpenResult: vi.fn() }
  render(<CommandPalette open pages={pages} {...on} />)
  return { ...on, input: screen.getByRole('combobox', { name: 'Search Numbat' }) }
}

beforeEach(() => {
  // jsdom has the element but not the method.
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.open = true
  }
})
afterEach(() => vi.restoreAllMocks())

describe('search', () => {
  it('lists the pages first, and opens one', () => {
    const { onOpenPage, onClose } = show()
    fireEvent.click(screen.getByRole('option', { name: 'Audit log' }))
    expect(onOpenPage).toHaveBeenCalledWith('audit')
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('groups what it finds, and opens the one chosen with the keyboard', async () => {
    vi.spyOn(api, 'search').mockResolvedValue({ query: 'syd', total: 2, results: hits })
    const { input, onOpenResult } = show()
    fireEvent.change(input, { target: { value: 'syd' } })
    expect(await screen.findByText('Endpoints')).toBeInTheDocument()
    expect(screen.getByText('Vulnerabilities')).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /SYD-EXEC-LT04/ })).toHaveAttribute('aria-selected', 'true')
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    fireEvent.keyDown(input, { key: 'Enter' })
    expect(onOpenResult).toHaveBeenCalledWith(hits[1])
  })

  it('says when nothing matches, and when the search failed', async () => {
    const search = vi.spyOn(api, 'search').mockResolvedValue({ query: 'zzz', total: 0, results: [] })
    const { input } = show()
    fireEvent.change(input, { target: { value: 'zzz' } })
    expect(await screen.findByText('Nothing matches.')).toBeInTheDocument()
    search.mockRejectedValue(new Error('offline'))
    fireEvent.change(input, { target: { value: 'zzzz' } })
    expect(await screen.findByText('The search did not work. Try again.')).toBeInTheDocument()
  })
})
