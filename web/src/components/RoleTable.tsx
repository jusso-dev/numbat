import { Check } from 'lucide-react'
import { SectionCard } from './ui'
import { scrollable } from '../lib/scrollable'

const ROLES = ['viewer', 'auditor', 'analyst', 'operator', 'approver', 'admin']

/** What people can do, and the permissions it takes. */
const ABILITIES: Array<[string, string[]]> = [
  ['See what Numbat has found', ['devices:read', 'vulns:read', 'scans:read', 'heal:read', 'm365:read']],
  ['Download reports', ['reports:export']],
  ['Read the audit log and download evidence packs', ['audit:read']],
  ['Run scans and update vulnerability data', ['scans:run', 'vulns:sync']],
  ['Plan fixes', ['heal:plan']],
  ['Request fixes and move them to the next ring', ['heal:request', 'heal:execute']],
  ['Approve fixes', ['heal:approve']],
  ['Accept a risk instead of fixing it', ['risk:accept']],
  ['Attest to controls Numbat cannot check', ['compliance:attest']],
  ['Manage endpoints and deploy agents', ['devices:write', 'intune:package']],
  ['Change settings and access', ['settings:manage']],
]

/** Who can do what. The server sends the permissions, so this always matches what it enforces. */
export function RoleTable({ matrix }: { matrix: Record<string, string[]> }) {
  const roles = ROLES.filter((r) => matrix[r])
  return (
    <SectionCard flush title="Roles" subtitle="Give roles to Entra ID groups in Numbat's configuration">
      <div ref={scrollable('What each role can do')} className="relative overflow-x-auto">
        <table className="data-table not-stacked min-w-[44rem]">
          <thead>
            <tr>
              <th scope="col">What they can do</th>
              {roles.map((r) => (
                <th key={r} scope="col" className="w-24 text-center capitalize">{r}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {ABILITIES.map(([label, needs]) => (
              <tr key={label}>
                <th scope="row" className="font-normal text-ink-2">{label}</th>
                {roles.map((r) => (
                  <td key={r} className="py-2 text-center">
                    {needs.every((p) => matrix[r].includes(p)) && <Check aria-label="Yes" className="mx-auto h-4 w-4 text-ink" />}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </SectionCard>
  )
}
