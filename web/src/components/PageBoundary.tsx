import { Component, type ReactNode } from 'react'
import { button } from './styles'

/** Keeps a fault in one page from taking down the whole console. Going to another page starts afresh. */
export class PageBoundary extends Component<{ page: string; children: ReactNode }, { failedOn: string }> {
  state = { failedOn: '' }

  static getDerivedStateFromError() {
    return { failedOn: '?' }
  }

  componentDidCatch() {
    this.setState({ failedOn: this.props.page })
  }

  componentDidUpdate(before: { page: string }) {
    if (this.state.failedOn && before.page !== this.props.page) this.setState({ failedOn: '' })
  }

  render() {
    if (!this.state.failedOn) return this.props.children
    return (
      <div role="alert" className="py-16 text-center text-sm text-ink-2">
        <p className="text-base font-semibold text-ink">This page stopped working</p>
        <p className="mt-1">Nothing was lost. Reload to try again, or go to another page.</p>
        <button type="button" onClick={() => window.location.reload()} className={`mt-4 ${button}`}>
          Reload
        </button>
      </div>
    )
  }
}
