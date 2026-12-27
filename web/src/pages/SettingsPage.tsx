import { useCallback, useEffect, useState } from 'react'
import { AccessControl } from '../components/AccessControl'
import { AlertChannels } from '../components/AlertChannels'
import { Connections, type Connection } from '../components/Connections'
import { RoleTable } from '../components/RoleTable'
import { Backups, HealthChecks, SettingsCopy, SigningKey } from '../components/ServerCare'
import { SectionCard } from '../components/ui'
import { api } from '../lib/api'
import type { AuthConfig, Principal } from '../lib/types'
import { Tabs } from '../components/Tabs'
import { useTab } from '../lib/address'

type Tab = 'server' | 'health' | 'access' | 'alerts'

export function SettingsPage({
  principal,
  authConfig,
  onSwitchPersona,
}: {
  principal: Principal
  authConfig: AuthConfig | null
  onSwitchPersona: (identifier: string) => Promise<void>
}) {
  const [settings, setSettings] = useState<Record<string, unknown> | null>(null)
  const [problem, setProblem] = useState('')
  const canManage = principal.permissions.includes('settings:manage')
  const canReadAudit = principal.permissions.includes('audit:read')
  const sample = Boolean(authConfig?.local_demo_auth_enabled)

  const load = useCallback(async () => setSettings(await api.settings()), [])
  useEffect(() => {
    load().catch((e: unknown) => setProblem(e instanceof Error ? e.message : 'The settings could not be loaded.'))
  }, [load])

  const tabs: Array<[Tab, string]> = [
    ['server', 'This server'],
    ...(canReadAudit ? ([['health', 'Health']] as Array<[Tab, string]>) : []),
    ['access', 'Access'],
    ...(canReadAudit ? ([['alerts', 'Alerts']] as Array<[Tab, string]>) : []),
  ]

  const [tab, setTab] = useTab<Tab>('server', tabs.map(([id]) => id))

  return (
    <div>
      <Tabs label="Settings" tabs={tabs} value={tab} onChange={setTab} />
      {problem && <p role="alert" className="mb-6 text-sm text-critical">{problem}</p>}

      <div role="tabpanel" className={tab === 'server' ? 'grid items-start gap-6 xl:grid-cols-2' : 'space-y-6'}>
        {tab === 'server' && (
          <>
            {sample && authConfig && (
              <SectionCard title="Look around as someone else" className="xl:col-span-2">
                <div className="flex flex-wrap gap-2">
                  {authConfig.demo_personas.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      disabled={p.email === principal.email}
                      onClick={() => void onSwitchPersona(p.id)}
                      className="rounded-md border border-rule-strong bg-surface px-3 py-2 text-left text-sm text-ink hover:border-accent-rule hover:bg-accent-tint disabled:cursor-default disabled:border-accent disabled:bg-accent-tint"
                    >
                      <span className="block font-medium">{p.display_name}</span>
                      <span className="block text-xs text-muted">{p.title}</span>
                    </button>
                  ))}
                </div>
              </SectionCard>
            )}
            {settings && (
              <>
                <SectionCard title="About">
                  <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
                    <dt className="text-muted">Organisation</dt>
                    <dd className="text-ink">{String(settings.organisation_name || 'Not set')}</dd>
                    <dt className="text-muted">Region</dt>
                    <dd className="text-ink">{String(settings.deployment_region || 'Not set')}</dd>
                    <dt className="text-muted">For developers</dt>
                    <dd className="flex gap-4">
                      <a href="/api/v1/openapi.yaml" target="_blank" rel="noreferrer" className="text-accent hover:underline">API description</a>
                      <a href="/api/v1/metrics" target="_blank" rel="noreferrer" className="text-accent hover:underline">Prometheus metrics</a>
                    </dd>
                  </dl>
                </SectionCard>
                <Connections connections={(settings.connections as Connection[] | undefined) ?? null} sample={sample} />
                <SigningKey settings={settings} canManage={canManage} onReplaced={load} />
              </>
            )}
            {canManage && <Backups />}
            {canManage && <SettingsCopy />}
          </>
        )}

        {tab === 'health' && <HealthChecks />}

        {tab === 'access' && (
          <>
            <SectionCard title="Sign-in">
              <p className="text-sm text-ink-2">
                {authConfig?.entra_oidc_enabled
                  ? `People sign in with Microsoft Entra ID, from tenant ${authConfig.entra_tenant_id}.`
                  : sample
                    ? 'This is the sample estate, so anyone can sign in as anyone. A real one uses Microsoft Entra ID.'
                    : 'Microsoft Entra ID is not set up, so nobody can sign in.'}
              </p>
            </SectionCard>
            {canManage && <AccessControl />}
            {authConfig && <RoleTable matrix={authConfig.role_matrix} />}
          </>
        )}

        {tab === 'alerts' && <AlertChannels canManage={canManage} />}
      </div>
    </div>
  )
}
