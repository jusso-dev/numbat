import type { Delivery } from '../lib/types'

const time = (iso: string) =>
  new Date(iso).toLocaleString('en-AU', { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' })

/** Says plainly whether an alert or ticket reached the other system, and what happens next if it did not. */
export function DeliveryStatus({ item, onRetry }: { item: Delivery; onRetry?: () => void }) {
  switch (item.delivery_status) {
    case 'delivered':
      return <span className="text-good">Delivered</span>
    case 'waiting':
      return item.delivery_error ? (
        <span className="break-words text-warning">
          Not delivered yet: {item.delivery_error}.
          {item.next_attempt_at && ` Trying again ${time(item.next_attempt_at)}.`}
        </span>
      ) : (
        <span className="text-muted">Sending</span>
      )
    case 'failed':
      return (
        <span className="break-words text-critical">
          Not delivered: {item.delivery_error || 'the other system refused it'}.
          {onRetry && (
            <button type="button" onClick={onRetry} className="ml-2 font-medium text-accent hover:underline">
              Try again
            </button>
          )}
        </span>
      )
    default:
      return <span className="text-muted">Not sent. The sample estate does not contact other systems.</span>
  }
}

export { field as fieldStyle, label as labelStyle, link as linkButton, primary as primaryButton, button as secondaryButton } from './styles'
