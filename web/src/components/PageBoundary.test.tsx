import { render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { PageBoundary } from './PageBoundary'

const Broken = () => {
  throw new Error('fault')
}

it('explains a page that breaks, and lets another page open', () => {
  vi.spyOn(console, 'error').mockImplementation(() => {})
  const { rerender } = render(<PageBoundary page="paths"><Broken /></PageBoundary>)
  expect(screen.getByRole('alert')).toHaveTextContent('This page stopped working')
  rerender(<PageBoundary page="devices"><p>Endpoints</p></PageBoundary>)
  expect(screen.getByText('Endpoints')).toBeInTheDocument()
  expect(screen.queryByRole('alert')).not.toBeInTheDocument()
})
