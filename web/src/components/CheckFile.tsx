import { useState } from 'react'
import { api } from '../lib/api'
import { button } from './styles'
import { SectionCard } from './ui'

/** Confirms that a report is exactly as Numbat made it. The file stays in the browser. Only its checksum is sent. */
export function CheckFile() {
  const [result, setResult] = useState<{ good: boolean; text: string } | null>(null)
  const check = async (file: File) => {
    setResult(null)
    try {
      const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer())
      const sum = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
      const found = await api.checkFile(sum)
      setResult(
        found.known
          ? {
              good: true,
              text: `${file.name} is exactly as Numbat made it for ${found.made_by} on ${new Date(found.made_at).toLocaleString('en-AU', { day: 'numeric', month: 'long', year: 'numeric', hour: 'numeric', minute: '2-digit' })}.`,
            }
          : { good: false, text: `Numbat did not make ${file.name}, or it has been changed since.` },
      )
    } catch (e) {
      setResult({ good: false, text: e instanceof Error ? e.message : 'The file could not be checked.' })
    }
  }
  return (
    <SectionCard title="Check a report someone gave you">
      <p className="text-sm text-ink-2">
        Numbat records the checksum of every report it makes in its audit log. Choose a file to see whether it has been changed. It is not uploaded.
      </p>
      <label className={`mt-4 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-focus ${button}`}>
        Choose a file
        <input
          type="file"
          className="sr-only"
          onChange={(e) => {
            const file = e.target.files?.[0]
            e.target.value = ''
            if (file) void check(file)
          }}
        />
      </label>
      <p role="status" className={`mt-3 text-sm empty:hidden ${result?.good ? 'text-good' : 'text-critical'}`}>{result?.text}</p>
    </SectionCard>
  )
}
