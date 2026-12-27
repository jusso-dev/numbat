import { useRef, useState, type ReactNode } from 'react'
import { button, primary } from './styles'

/** A button for something that cannot be undone. It says what will happen, and asks first. */
export function ConfirmButton({
  label,
  title,
  children,
  confirm,
  onConfirm,
  className,
  disabled,
  ready = true,
}: {
  label: string
  title: string
  children: ReactNode
  confirm: string
  onConfirm: () => Promise<void>
  className: string
  disabled?: boolean
  /** Set to false while something in the dialog still has to be filled in. */
  ready?: boolean
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState(false)
  const go = async () => {
    setBusy(true)
    try {
      await onConfirm()
    } finally {
      setBusy(false)
      dialog.current?.close()
    }
  }
  return (
    <>
      <button type="button" disabled={disabled} onClick={() => dialog.current?.showModal()} className={className}>
        {label}
      </button>
      <dialog
        ref={dialog}
        aria-label={title}
        className="m-auto w-full max-w-md rounded-lg border border-rule bg-surface p-6 text-left shadow-xl backdrop:bg-navy/40"
      >
        <h3 className="text-base font-semibold text-ink">{title}</h3>
        <div className="mt-2 space-y-2 text-sm text-ink-2">{children}</div>
        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            autoFocus
            onClick={() => dialog.current?.close()}
            className={button}
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy || !ready}
            onClick={() => void go()}
            className={primary}
          >
            {busy ? 'Working...' : confirm}
          </button>
        </div>
      </dialog>
    </>
  )
}
