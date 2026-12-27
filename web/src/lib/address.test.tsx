import { act, fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { openAddress, openHere, useAddress, useFilters, useParam, useTab } from './address'

const USUAL = { search: '', status: 'open', late: false }
function Page() {
  const { path, visit } = useAddress()
  const [tab, setTab] = useTab('one', ['one', 'two'])
  const [item] = useParam('item', '')
  const [filters, set] = useFilters(USUAL)
  return (
    <div>
      <p data-testid="where">{`${path} ${tab} ${item} ${filters.search} ${filters.status || 'everything'} ${filters.late}`}</p>
      <p data-testid="visit">{visit}</p>
      <button type="button" onClick={() => setTab('two')}>Two</button>
      <button type="button" onClick={() => set({ search: 'chrome', status: '', late: true })}>Filter</button>
    </div>
  )
}
const where = () => screen.getByTestId('where').textContent

beforeEach(() => {
  window.scrollTo = vi.fn()
})

describe('the address', () => {
  it('keeps filters and tabs, and leaves out the usual ones', () => {
    render(<Page />)
    expect(where()).toBe('/ one   open false')
    fireEvent.click(screen.getByRole('button', { name: 'Filter' }))
    expect(where()).toBe('/ one  chrome everything true')
    expect(window.location.search).toBe('?search=chrome&status=any&late=yes')
    // A different tab has different things to search
    fireEvent.click(screen.getByRole('button', { name: 'Two' }))
    expect(window.location.search).toBe('?tab=two')
    expect(where()).toBe('/ two   open false')
  })

  it('shows what a link asked for, and ignores a tab that does not exist', () => {
    window.history.replaceState(null, '', '/endpoints?tab=three&search=syd')
    render(<Page />)
    expect(where()).toBe('/endpoints one  syd open false')
  })

  it('starts a page afresh when it is opened, but not when something on it is', async () => {
    render(<Page />)
    const before = Number(screen.getByTestId('visit').textContent)
    act(() => openAddress('/endpoints', { search: 'syd' }))
    expect(where()).toBe('/endpoints one  syd open false')
    expect(Number(screen.getByTestId('visit').textContent)).toBe(before + 1)
    act(() => openHere({ item: 'dev-1' }))
    expect(where()).toBe('/endpoints one dev-1  open false')
    expect(Number(screen.getByTestId('visit').textContent)).toBe(before + 1)
    window.history.back()
    await vi.waitFor(() => expect(where()).toBe('/endpoints one  syd open false'))
  })
})
