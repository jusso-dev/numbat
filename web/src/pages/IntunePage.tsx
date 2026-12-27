import { useCallback, useEffect, useState } from 'react'
import { CopyButton, Copyable } from '../components/Copyable'
import { StatusBadge, SectionCard } from '../components/ui'
import { api, saveFile, type AgentFile, type HostedAgent } from '../lib/api'
import type { EnrolmentToken, IntuneProactiveRemediation } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { field as input, primary, dangerButton, button as secondary } from '../components/styles'
import { GROUP_NAME } from '../lib/heal'
import { scrollable } from '../lib/scrollable'


const RINGS = [
  { id: 'canary', label: 'Canary: a few test endpoints, first to get each fix' },
  { id: 'pilot', label: 'Pilot: a wider group, after canary succeeds' },
  { id: 'broad', label: 'Everyone else' },
]

const PLATFORMS = [
  { id: 'intune', label: 'Windows with Intune' },
  { id: 'windows', label: 'One Windows endpoint' },
  { id: 'macos', label: 'macOS' },
  { id: 'linux', label: 'Linux' },
] as const
type Platform = (typeof PLATFORMS)[number]['id']

const CHECK: Record<Platform, string> = {
  intune: `& "$env:ProgramFiles\\Numbat\\numbat-agent.exe" --self-check`,
  windows: `& "$env:ProgramFiles\\Numbat\\numbat-agent.exe" --self-check`,
  macos: `sudo /Library/Numbat/numbat-agent --self-check --state-file "/Library/Application Support/Numbat/agent-state.json"`,
  linux: 'sudo /usr/local/bin/numbat-agent --self-check --state-file /var/lib/numbat/agent-state.json',
}

const INTUNE_FIELDS = [
  ['Install command', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File install-numbat-agent.ps1'],
  ['Uninstall command', 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File uninstall-numbat-agent.ps1'],
]

const OS_NAME: Record<string, string> = { windows: 'Windows', darwin: 'macOS', linux: 'Linux' }
const day = (iso: string) => new Date(iso).toLocaleDateString('en-AU', { day: 'numeric', month: 'short', year: 'numeric' })

/** The address this page was opened at, if other endpoints could use it too. */
function usableOrigin(sample: boolean): string {
  const { protocol, hostname, origin } = window.location
  const local = hostname === 'localhost' || hostname === '[::1]' || hostname.startsWith('127.')
  return sample || (protocol === 'https:' && !local) ? origin : ''
}

function Script({ file }: { file: AgentFile }) {
  return (
    <details>
      <summary className="cursor-pointer py-2.5 text-sm text-ink">
        <span className="font-mono text-xs">{file.filename}</span>
        <span className="ml-3 text-ink-2">{file.description}</span>
      </summary>
      <div className="pb-4 pl-6">
        <div className="mb-2 flex justify-end">
          <CopyButton text={file.content} label={`Copy ${file.filename}`} />
        </div>
        <pre ref={scrollable(file.filename)} className="max-h-96 overflow-auto rounded-md bg-paper-2 p-3 font-mono text-xs leading-relaxed text-ink">{file.content}</pre>
      </div>
    </details>
  )
}

export function IntunePage({ sample = false }: { sample?: boolean }) {
  const [tokens, setTokens] = useState<EnrolmentToken[]>([])
  const [agents, setAgents] = useState<HostedAgent[] | null>(null)
  const [remediations, setRemediations] = useState<IntuneProactiveRemediation[]>([])
  const [address, setAddress] = useState(() => usableOrigin(sample))
  const [name, setName] = useState('Pilot endpoints')
  const [ring, setRing] = useState('pilot')
  const [autoHeal, setAutoHeal] = useState(false)
  const [days, setDays] = useState(30)
  const [most, setMost] = useState('')
  const [made, setMade] = useState<{ token: string; files: AgentFile[]; request: Record<string, unknown> } | null>(null)
  const [platform, setPlatform] = useState<Platform>('intune')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')

  const attempt = async (work: () => Promise<void>) => {
    setBusy(true)
    setProblem('')
    try {
      await work()
    } catch (e) {
      setProblem(e instanceof Error ? e.message : 'Something went wrong. Try again.')
    } finally {
      setBusy(false)
    }
  }
  const loadTokens = useCallback(async () => setTokens((await api.intuneTokens()).tokens), [])
  useEffect(() => {
    void attempt(async () => {
      await loadTokens()
      setAgents((await api.intuneBinaries()).binaries ?? [])
      setRemediations((await api.intuneProactiveRemediations()).packs)
    })
  }, [loadTokens])

  const create = (e: React.FormEvent) => {
    e.preventDefault()
    void attempt(async () => {
      const wanted = { server_url: address, ring, allow_auto_heal: autoHeal }
      // Find any problem with the address before making a token for it.
      await api.agentScripts({ ...wanted, enrolment_token: 'nbt_enrol_not-made-yet' })
      const { plaintext_token: token } = await api.createIntuneToken({ name, default_ring: ring, allow_auto_heal: autoHeal, ttl_days: days, max_uses: Number(most) || 0 })
      await loadTokens()
      const request = { ...wanted, enrolment_token: token }
      setMade({ token, request, files: (await api.agentScripts(request)).files })
    })
  }

  const noAgents = agents?.length === 0
  const scripts = made?.files.filter((f) => f.platform === (platform === 'intune' ? 'windows' : platform)) ?? []

  return (
    <div className="space-y-8">
      {noAgents && (
        <p className="rounded-lg border border-warning-rule bg-warning-tint px-5 py-4 text-sm text-warning">
          This server has no agent to install. Use the Numbat container image, which includes them, or put the agents in the
          folder set by <code className="font-mono text-xs">NUMBAT_DOWNLOADS_DIR</code>.
        </p>
      )}

      <SectionCard title="1. Create install scripts">
        <p className="text-sm text-ink-2">
          The scripts include an enrolment token, which lets endpoints join Numbat. Make a separate one for each group, so you
          can revoke it without affecting the others.
        </p>
        <form onSubmit={create} className="mt-5 grid gap-x-10 gap-y-5 lg:grid-cols-2">
          <div className="space-y-5">
          <div>
            <label htmlFor="address" className="text-sm font-medium text-ink">Address endpoints use to reach Numbat</label>
            <input
              id="address"
              type="url"
              required
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="https://numbat.example.gov.au"
              className={input}
            />
          </div>
          <div className="grid gap-5 sm:grid-cols-[1fr_12rem]">
            <div>
              <label htmlFor="token-name" className="text-sm font-medium text-ink">Name for this group</label>
              <input id="token-name" required value={name} onChange={(e) => setName(e.target.value)} className={input} />
            </div>
            <div>
              <label htmlFor="token-days" className="text-sm font-medium text-ink">New endpoints can join for</label>
              <select id="token-days" value={days} onChange={(e) => setDays(Number(e.target.value))} className={input}>
                {[7, 30, 90].map((d) => (
                  <option key={d} value={d}>{d} days</option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="token-most" className="block text-sm font-medium text-ink">
              How many can join, at most <span className="font-normal text-muted">(optional)</span>
            </label>
            <input id="token-most" type="number" min={1} step={1} value={most} onChange={(e) => setMost(e.target.value)} placeholder="No limit" className={`${input} sm:max-w-48`} />
          </div>
          </div>
          <div className="space-y-5">
          <fieldset>
            <legend className="text-sm font-medium text-ink">Which group are they in?</legend>
            <div className="mt-2 space-y-2 text-sm text-ink-2">
              {RINGS.map((r) => (
                <label key={r.id} className="flex items-center gap-2">
                  <input type="radio" name="ring" checked={ring === r.id} onChange={() => setRing(r.id)} /> {r.label}
                </label>
              ))}
            </div>
          </fieldset>
          <label className="flex items-start gap-2 text-sm text-ink-2">
            <input type="checkbox" className="mt-0.5" checked={autoHeal} onChange={(e) => setAutoHeal(e.target.checked)} />
            <span>
              Let Auto-Heal fix the Windows endpoints. Otherwise, the agent only reports
            </span>
          </label>
          </div>
          <button type="submit" disabled={busy || noAgents} className={`justify-self-start ${made ? secondary : primary}`}>
            {made ? 'Create scripts for another group' : 'Create install scripts'}
          </button>
        </form>
        {problem && <p role="alert" className="mt-4 text-sm text-critical">{problem}</p>}
      </SectionCard>

      {made && (
        <>
          <SectionCard title="2. Install the agent">
            <Tabs
              label="Platform"
              tabs={PLATFORMS.map((p) => [p.id, p.label] as const)}
              value={platform}
              onChange={setPlatform}
              className="-mt-2"
            />
            <div className="mt-5 space-y-5 text-sm text-ink-2">
              {platform === 'intune' && (
                <ol className="list-decimal space-y-3 pl-5">
                  <li>
                    Download the package and extract it. Keep it private, because it holds the enrolment token.
                    <span className="mt-2 block">
                      <button type="button" disabled={busy} onClick={() => void attempt(async () => saveFile(await api.agentPackage(made.request)))} className={primary}>
                        Download the package
                      </button>
                    </span>
                  </li>
                  <li>
                    Put Microsoft&apos;s{' '}
                    <a href="https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool" target="_blank" rel="noreferrer" className="text-accent underline">
                      IntuneWinAppUtil.exe
                    </a>{' '}
                    in the folder, and run <code className="font-mono text-xs">build-intunewin.ps1</code>.
                  </li>
                  <li>
                    In Intune, add a Windows app (Win32) from the <code className="font-mono text-xs">.intunewin</code> file, with these settings:
                    <div className="mt-3 space-y-3">
                      {INTUNE_FIELDS.map(([label, text]) => (
                        <Copyable key={label} label={label} text={text} />
                      ))}
                      <p>Install behaviour: System</p>
                      <p>
                        Detection rule: custom script, <code className="font-mono text-xs">detect-numbat-agent.ps1</code>, run as 64-bit
                      </p>
                    </div>
                  </li>
                </ol>
              )}
              {platform === 'windows' && <p>Run install-numbat-agent.ps1 as an administrator.</p>}
              {platform === 'macos' && <p>Add install-macos.sh to Intune as a shell script that does not run as the signed-in user, or run it with sudo.</p>}
              {platform === 'linux' && <p>Run install-linux.sh as root. It needs systemd.</p>}
              <div className="divide-y divide-rule border-y border-rule">
                {scripts.map((f) => <Script key={f.filename} file={f} />)}
              </div>
              <p>
                Each script checks the agent against its SHA-256 checksum, and installs nothing if it does not match. Running it
                again upgrades the agent.
              </p>
              <Copyable label="The enrolment token, if you need it on its own. It is not shown again" text={made.token} />
            </div>
          </SectionCard>

          <SectionCard title="3. Check that it worked">
            <p className="mb-3 text-sm text-ink-2">
              The endpoint appears under Endpoints within a minute or so of installing. If it does not, run this on it:
            </p>
            <Copyable label="Check the agent" text={CHECK[platform]} />
          </SectionCard>
        </>
      )}

      <section>
        <h2 className="text-base font-semibold text-ink">Enrolment tokens</h2>
        {tokens.length === 0 ? (
          <p className="mt-2 text-sm text-ink-2">None yet.</p>
        ) : (
          <div ref={scrollable('Enrolment tokens')} className="mt-3 panel relative overflow-x-auto">
            <table className="data-table lg:min-w-[44rem]">
              <thead>
                <tr>
                  {['Name', 'Starts with', 'Group', 'Auto-Heal', 'Endpoints joined', 'Status', ''].map((h) => (
                    <th key={h} scope="col">{h || <span className="sr-only">Revoke</span>}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => {
                  const expired = Date.parse(t.expires_at) < Date.now()
                  return (
                    <tr key={t.id}>
                      <td className="text-ink">{t.name}</td>
                      <td data-label="Starts with" className="font-mono text-xs text-ink-2">{t.token_prefix}</td>
                      <td data-label="Group" className="text-ink-2">{GROUP_NAME[t.default_ring] ?? t.default_ring}</td>
                      <td data-label="Auto-Heal" className="text-ink-2">{t.allow_auto_heal ? 'Allowed' : 'Off'}</td>
                      <td data-label="Endpoints joined" className="text-ink-2">{t.max_uses ? `${t.uses_count} of ${t.max_uses}` : t.uses_count}</td>
                      <td className="text-ink-2">
                        {t.revoked ? <StatusBadge tone="slate">Revoked</StatusBadge> : expired ? <StatusBadge tone="slate">Expired</StatusBadge> : t.max_uses > 0 && t.uses_count >= t.max_uses ? <StatusBadge tone="slate">Full</StatusBadge> : `Until ${day(t.expires_at)}`}
                      </td>
                      <td className="text-right">
                        {!t.revoked && !expired && (
                          <button
                            type="button"
                            disabled={busy}
                            aria-label={`Revoke ${t.name}`}
                            onClick={() => void attempt(async () => { await api.revokeIntuneToken(t.id); await loadTokens() })}
                            className={dangerButton}
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-3 text-sm text-muted">Revoking a token stops new endpoints from joining. Endpoints that have joined keep working.</p>
      </section>

      {agents && agents.length > 0 && (
        <section>
          <h2 className="text-base font-semibold text-ink">Agent files</h2>
          <p className="mt-1 text-sm text-ink-2">
            Use a checksum to allow the agent in App Control for Business or AppLocker. To see what the agent would report
            before you enrol anything, run it with <code className="font-mono text-xs">--print-telemetry</code>. It sends nothing.
          </p>
          <ul className="panel-list mt-3 text-sm">
            {agents.map((a) => (
              <li key={a.filename} className="flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5">
                <a href={a.download_path} className="w-64 font-medium text-accent hover:underline">
                  {OS_NAME[a.os] ?? a.os} ({a.arch === 'arm64' ? 'ARM' : 'Intel or AMD'})
                </a>
                <code className="min-w-0 flex-1 break-all font-mono text-xs text-ink-2">{a.sha256}</code>
                <CopyButton text={a.sha256} label={`Copy the checksum of ${a.filename}`} />
              </li>
            ))}
          </ul>
        </section>
      )}

      {remediations.length > 0 && (
        <section>
          <h2 className="text-base font-semibold text-ink">Intune remediations</h2>
          <p className="mt-1 text-sm text-ink-2">
            Pairs of scripts for Intune, to fix common settings on endpoints where Auto-Heal is off. They are in the package too. In Intune, set "Run script in 64-bit PowerShell" to Yes.
          </p>
          <div className="panel mt-3 divide-y divide-rule">
            {remediations.map((r) => (
              <details key={r.id} data-testid="remediation" className="px-4">
                <summary className="cursor-pointer py-2.5 text-sm text-ink">{r.name}</summary>
                <div className="pb-2 pl-6">
                  <p className="text-sm text-ink-2">{r.summary}</p>
                  <Script file={{ filename: r.detect_filename, platform: 'windows', description: 'Finds endpoints that need it', content: r.detect_script }} />
                  <Script file={{ filename: r.remediate_filename, platform: 'windows', description: 'Fixes them', content: r.remediate_script }} />
                </div>
              </details>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}
