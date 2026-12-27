import { SectionCard } from './ui'

export interface Connection {
  hosts: string[]
  purpose: string
  sends: string
}

/** Every system Numbat contacts by itself, for people who have to approve its network access. */
export function Connections({ connections, sample }: { connections: Connection[] | null; sample: boolean }) {
  return (
    <SectionCard title="What Numbat connects to">
      {connections === null ? null : connections.length === 0 ? (
        <p className="text-sm text-ink-2">
          {sample
            ? 'The sample estate does not contact any other system.'
            : 'Nothing. Agents and browsers connect to Numbat, and it does not contact any other system.'}
        </p>
      ) : (
        <>
          <ul className="divide-y divide-rule text-sm">
            {connections.map((c) => (
              <li key={c.purpose} className="py-3 first:pt-0">
                <p className="font-medium text-ink">{c.purpose}</p>
                <p className="mt-0.5 break-words font-mono text-xs text-ink-2">{c.hosts.join(', ')}</p>
                <p className="mt-0.5 text-xs text-muted">Sends: {c.sends}.</p>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-muted">
            Scans you start yourself also connect to the target you give. Nothing is sent to the makers of Numbat.
          </p>
        </>
      )}
    </SectionCard>
  )
}
