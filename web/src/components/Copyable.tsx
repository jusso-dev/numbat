import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { smallButton } from './styles'

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [state, setState] = useState<'' | 'copied' | 'failed'>('')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setState('copied')
    } catch {
      setState('failed') // Browsers only allow this over HTTPS.
    }
    setTimeout(() => setState(''), 2000)
  }
  const Icon = state === 'copied' ? Check : Copy
  return (
    <button
      type="button"
      onClick={() => void copy()}
      aria-label={state ? undefined : label}
      className={`shrink-0 ${smallButton}`}
    >
      <Icon aria-hidden className="h-3.5 w-3.5" />
      {state === 'copied' ? 'Copied' : state === 'failed' ? 'Select it and copy' : 'Copy'}
    </button>
  )
}

/** A value or command to paste somewhere else. */
export function Copyable({ label, text }: { label: string; text: string }) {
  return (
    <div>
      <p className="text-sm text-ink-2">{label}</p>
      <div className="mt-1 flex items-start gap-2">
        <code className="min-w-0 flex-1 break-all rounded-md bg-paper-2 px-3 py-1.5 font-mono text-xs text-ink">{text}</code>
        <CopyButton text={text} label={`Copy: ${label}`} />
      </div>
    </div>
  )
}
