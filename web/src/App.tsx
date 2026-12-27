import { Suspense, lazy, useCallback, useEffect, useState } from 'react'
import {
  Activity,
  AlertOctagon,
  Cloud,
  FileBarChart2,
  Fingerprint,
  GitBranch,
  Globe,
  Laptop,
  Menu,
  Package,
  Search,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Wrench,
} from 'lucide-react'
import { AccountMenu } from './components/AccountMenu'
import { CommandPalette } from './components/CommandPalette'
import { ConfirmSignIn } from './components/ConfirmSignIn'
import { LogoMark } from './components/Logo'
import { SignIn } from './components/SignIn'
import { api, SIGNED_OUT } from './lib/api'
import { openAddress, useAddress, useParam } from './lib/address'
import { setDemoMode } from './lib/demo'
import type { FixRequest } from './lib/heal'
import type { AttackPathRemediation, AuthConfig, DashboardPayload, GlobalSearchHit, Principal } from './lib/types'
import { PageBoundary } from './components/PageBoundary'
import { DashboardPage } from './pages/DashboardPage'
import { Loading } from './components/Loading'

const AttackPathsPage = lazy(() =>
  import('./pages/AttackPathsPage').then((m) => ({ default: m.AttackPathsPage })),
)
const AuditPage = lazy(() => import('./pages/AuditPage').then((m) => ({ default: m.AuditPage })))
const AutoHealPage = lazy(() =>
  import('./pages/AutoHealPage').then((m) => ({ default: m.AutoHealPage })),
)
const CompliancePage = lazy(() =>
  import('./pages/CompliancePage').then((m) => ({ default: m.CompliancePage })),
)
const DevicesPage = lazy(() =>
  import('./pages/DevicesPage').then((m) => ({ default: m.DevicesPage })),
)
const IntunePage = lazy(() =>
  import('./pages/IntunePage').then((m) => ({ default: m.IntunePage })),
)
const CloudPage = lazy(() => import('./pages/CloudPage').then((m) => ({ default: m.CloudPage })))
const M365Page = lazy(() => import('./pages/M365Page').then((m) => ({ default: m.M365Page })))
const ReportsPage = lazy(() =>
  import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })),
)
const ScannersPage = lazy(() =>
  import('./pages/ScannersPage').then((m) => ({ default: m.ScannersPage })),
)
const SettingsPage = lazy(() =>
  import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
)
const VulnerabilitiesPage = lazy(() =>
  import('./pages/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage })),
)

interface NavItem {
  id: string
  label: string
  path: string
  group: 'Risk' | 'Fixes' | 'Assurance' | 'Set up'
  icon: typeof Activity
  permission?: string
}

const SHORTCUT = /Mac|iPhone|iPad/.test(navigator.userAgent) ? '⌘K' : 'Ctrl K'

const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Overview', path: '/', group: 'Risk', icon: Activity },
  { id: 'vulnerabilities', label: 'Vulnerabilities', path: '/vulnerabilities', group: 'Risk', icon: AlertOctagon },
  { id: 'attack-paths', label: 'Attack paths', path: '/attack-paths', group: 'Risk', icon: GitBranch },
  { id: 'devices', label: 'Endpoints', path: '/endpoints', group: 'Risk', icon: Laptop },
  { id: 'scanners', label: 'Scans', path: '/scans', group: 'Risk', icon: Globe },
  { id: 'cloud', label: 'Cloud settings', path: '/cloud-settings', group: 'Risk', icon: SlidersHorizontal },
  { id: 'm365', label: 'Microsoft 365', path: '/microsoft-365', group: 'Risk', icon: Cloud },
  { id: 'auto-heal', label: 'Auto-Heal', path: '/auto-heal', group: 'Fixes', icon: Wrench },
  { id: 'compliance', label: 'Compliance', path: '/compliance', group: 'Assurance', icon: ShieldCheck },
  { id: 'reports', label: 'Reports', path: '/reports', group: 'Assurance', icon: FileBarChart2 },
  { id: 'audit', label: 'Audit log', path: '/audit-log', group: 'Assurance', icon: Fingerprint, permission: 'audit:read' },
  { id: 'intune', label: 'Deploy agents', path: '/deploy-agents', group: 'Set up', icon: Package, permission: 'intune:package' },
  { id: 'settings', label: 'Settings', path: '/settings', group: 'Set up', icon: Settings },
]
const NAV_GROUPS: NavItem['group'][] = ['Risk', 'Fixes', 'Assurance', 'Set up']

const SIGN_IN_PROBLEMS: Record<string, string> = {
  no_access: 'Your account has not been given access to Numbat. Ask your Numbat administrator to add you to a group that has a role.',
  too_many_groups:
    'Your account is in too many groups for Entra ID to list, so Numbat cannot tell which role you have. Ask your administrator to assign you an app role instead.',
  expired: 'That sign-in expired, or was started in another browser. Please try again.',
  cancelled: 'Sign-in was cancelled.',
  failed: 'Sign-in did not work. Please try again. If it keeps happening, your administrator can find the reason in the server log.',
}

/** The server sends people back here with a reason when a sign-in fails. */
function signInProblem(): string {
  const reason = new URLSearchParams(window.location.search).get('signin')
  if (!reason) return ''
  return SIGN_IN_PROBLEMS[reason] ?? SIGN_IN_PROBLEMS.failed
}

export default function App() {
  const [authConfig, setAuthConfig] = useState<AuthConfig | null>(null)
  const [principal, setPrincipal] = useState<Principal | null>(null)
  const [booting, setBooting] = useState(true)
  const { path, visit } = useAddress()
  /** One endpoint has its own title. */
  const [endpoint] = useParam('endpoint', '')
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null)
  const [fixRequest, setFixRequest] = useState<FixRequest | null>(null)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const [loginError, setLoginError] = useState(signInProblem)

  useEffect(() => {
    if (window.location.search.includes('signin=')) window.history.replaceState(null, '', window.location.pathname)
  }, [])

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setPaletteOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  // Sessions end after a while, or when an administrator ends them.
  const signedIn = principal !== null
  useEffect(() => {
    if (!signedIn) return
    const onSignedOut = () => {
      setPrincipal(null)
      setLoginError('You have been signed out. Sign in again to carry on.')
    }
    window.addEventListener(SIGNED_OUT, onSignedOut)
    return () => window.removeEventListener(SIGNED_OUT, onSignedOut)
  }, [signedIn])

  const loadDashboard = useCallback(async () => {
    try {
      const data = await api.dashboard()
      setDashboard(data)
    } catch {
      // handled via session state
    }
  }, [])

  useEffect(() => {
    let mounted = true
    ;(async () => {
      try {
        const cfg = await api.authConfig()
        if (!mounted) return
        setAuthConfig(cfg)
        try {
          const me = await api.me()
          if (!mounted) return
          setPrincipal(me.principal)
          await loadDashboard()
        } catch {
          // Not yet signed in
        }
      } finally {
        if (mounted) setBooting(false)
      }
    })()
    return () => {
      mounted = false
    }
  }, [loadDashboard])

  const handleDemoLogin = async (identifier: string) => {
    setLoginError('')
    try {
      const res = await api.demoLogin(identifier)
      setPrincipal(res.principal)
      await loadDashboard()
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : 'Sign-in failed')
    }
  }

  const handleLogout = async () => {
    await api.logout()
    setPrincipal(null)
    setDashboard(null)
    openAddress('/')
  }

  const fixTaken = useCallback(() => setFixRequest(null), [])
  const openPage = (id: string, params?: Record<string, string>) => openAddress(NAV_ITEMS.find((n) => n.id === id)?.path ?? '/', params)
  /** Takes a fix picked out on another page to Auto-Heal, which shows what it would change. */
  const planFix = (fix: FixRequest) => {
    setFixRequest(fix)
    openPage('auto-heal')
  }
  /** Opens one attack path by its ID, or searches them all. */
  const handleInspectAttackPaths = (query = '') => openPage('attack-paths', query.startsWith('AP-') ? { path: query } : { search: query })
  const openResult = (hit: GlobalSearchHit) => {
    const wanted = hit.filter_query ?? ''
    if (hit.type === 'attack_path' || hit.type === 'choke_point') handleInspectAttackPaths(wanted)
    else if (hit.type === 'device') openPage('devices', { endpoint: hit.id })
    else if (hit.type === 'vulnerability') openPage('vulnerabilities', { tab: 'findings', search: wanted })
    else openPage(hit.target_page)
  }

  const planPathFix = (fix: AttackPathRemediation) =>
    planFix({
      action_type: fix.benchmark_fix_id ? 'benchmark_fix' : fix.kind === 'auto_heal_uninstall' ? 'app_uninstall' : 'winget_upgrade',
      benchmark_fix_id: fix.benchmark_fix_id,
      package_id: fix.winget_id,
      package_name: fix.package_name,
      target_version: fix.target_version,
      cve_id: fix.cve_id,
      device: fix.target_device_id ? { id: fix.target_device_id, hostname: fix.target_hostname ?? 'this endpoint' } : undefined,
    })

  const title = principal ? (NAV_ITEMS.find((n) => n.path === path)?.label ?? 'Overview') : 'Sign in to Numbat'
  useEffect(() => {
    document.title = principal ? `${title}, Numbat` : title
  }, [title, principal])

  // Pages read this while they mount, so it has to be set before they render.
  const demo = principal?.auth_provider === 'local_demo'
  setDemoMode(demo)

  if (booting) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3">
        <LogoMark className="h-10 w-10" />
        <p className="text-sm text-muted">Loading</p>
      </div>
    )
  }

  if (!principal) return <SignIn config={authConfig} problem={loginError} onChoosePerson={(id) => void handleDemoLogin(id)} />

  const allowedNav = NAV_ITEMS.filter(
    (item) => !item.permission || principal.permissions.includes(item.permission),
  )
  const currentNav = allowedNav.find((n) => n.path === path) ?? allowedNav[0]

  return (
    <div className="min-h-screen">
      <ConfirmSignIn />
      <header className="sticky top-0 z-30 flex h-14 items-center gap-3 bg-navy px-3 text-on-navy sm:px-5 lg:gap-6">
        <button
          type="button"
          aria-label="Open menu"
          onClick={() => setMenuOpen(true)}
          className="rounded-md p-2 hover:bg-navy-2 focus-visible:outline-on-navy xl:hidden"
        >
          <Menu aria-hidden className="h-5 w-5" />
        </button>
        <div className="flex min-w-0 items-center gap-2.5">
          <LogoMark className="h-8 w-8" />
          <span className="text-lg font-semibold">Numbat</span>
          {dashboard?.organisation_name && (
            <span className="hidden min-w-0 truncate border-l border-navy-3 pl-3 text-sm text-on-navy-2 md:block" title={dashboard.organisation_name}>
              {dashboard.organisation_name}
            </span>
          )}
        </div>
        <div className="flex flex-1 justify-end lg:justify-center">
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="inline-flex items-center gap-2.5 rounded-md p-2 text-sm text-on-navy-2 hover:text-on-navy focus-visible:outline-on-navy sm:w-56 sm:border sm:border-navy-3 sm:bg-navy-2 sm:px-3 sm:py-1.5 sm:hover:border-on-navy-2 lg:w-full lg:max-w-md"
          >
            <Search aria-hidden className="h-4 w-4 shrink-0" />
            <span className="sr-only flex-1 truncate text-left sm:not-sr-only">Search</span>
            <kbd aria-hidden className="hidden font-sans text-xs md:block">{SHORTCUT}</kbd>
          </button>
        </div>
        {demo && (
          <span className="hidden whitespace-nowrap rounded-sm border border-navy-3 px-2 py-0.5 text-xs font-medium text-on-navy sm:block">Sample data</span>
        )}
        <AccountMenu principal={principal} onSignOut={() => void handleLogout()} />
      </header>

      <div className="flex">
        {menuOpen && (
          <button
            type="button"
            aria-label="Close menu"
            onClick={() => setMenuOpen(false)}
            className="fixed inset-0 z-30 bg-navy/60 xl:hidden"
          />
        )}
        <nav
          aria-label="Main"
          className={`fixed inset-y-0 left-0 z-40 w-60 shrink-0 space-y-5 overflow-y-auto border-r border-rule bg-surface px-3 py-5 xl:sticky xl:top-14 xl:z-auto xl:block xl:h-[calc(100dvh-3.5rem)] ${
            menuOpen ? 'block' : 'hidden'
          }`}
        >
          {NAV_GROUPS.map((group) => {
            const items = allowedNav.filter((i) => i.group === group)
            if (items.length === 0) return null
            return (
              <div key={group}>
                <div className="px-2.5 pb-1.5 text-xs font-semibold text-muted">{group}</div>
                {items.map((item) => {
                  const Icon = item.icon
                  const active = item.id === currentNav.id
                  return (
                    <button
                      key={item.id}
                      type="button"
                      aria-current={active ? 'page' : undefined}
                      onClick={() => {
                        openPage(item.id)
                        setMenuOpen(false)
                        if (item.id === 'dashboard') void loadDashboard()
                      }}
                      className={`flex w-full items-center gap-2.5 whitespace-nowrap rounded-md px-2.5 py-1.5 text-left text-sm font-medium ${
                        active ? 'bg-accent-tint text-accent' : 'text-ink-2 hover:bg-paper-2 hover:text-ink'
                      }`}
                    >
                      <Icon aria-hidden className={`h-4 w-4 shrink-0 ${active ? '' : 'text-muted'}`} />
                      {item.label}
                    </button>
                  )
                })}
              </div>
            )
          })}
        </nav>

        <CommandPalette
          open={paletteOpen}
          onClose={() => setPaletteOpen(false)}
          pages={allowedNav}
          onOpenPage={openPage}
          onOpenResult={openResult}
        />

        <main className="mx-auto w-full min-w-0 max-w-[90rem] flex-1 px-4 pb-16 pt-6 sm:px-8">
          <div className={`mb-5 min-h-9 flex-wrap items-center justify-between gap-x-8 gap-y-3 ${endpoint ? 'hidden' : 'flex'}`}>
            <h1 className="text-2xl font-semibold text-ink">{currentNav.label}</h1>
            <div id="page-actions" className="flex flex-wrap gap-2 empty:hidden" />
          </div>
          <PageBoundary key={visit} page={currentNav.id}>
          <Suspense fallback={<Loading />}>
            {currentNav.id === 'dashboard' && dashboard && (
              <DashboardPage
                data={dashboard}
                onNavigate={openPage}
                onOpenUpdate={(u) => openPage('vulnerabilities', { update: u.key, search: u.software })}
                onInspectAttackPaths={handleInspectAttackPaths}
              />
            )}
            {currentNav.id === 'attack-paths' && (
              <AttackPathsPage
                principal={principal}
                onPlanFix={planPathFix}
                onNavigate={openPage}
              />
            )}
            {currentNav.id === 'devices' && (
              <DevicesPage
                principal={principal}
                onPlanFix={planFix}
                onInspectAttackPaths={handleInspectAttackPaths}
              />
            )}
            {currentNav.id === 'vulnerabilities' && (
              <VulnerabilitiesPage
                principal={principal}
                onPlanFix={planFix}
                onInspectAttackPaths={handleInspectAttackPaths}
              />
            )}
            {currentNav.id === 'auto-heal' && (
              <AutoHealPage
                principal={principal}
                request={fixRequest}
                onRequestTaken={fixTaken}
              />
            )}
            {currentNav.id === 'scanners' && (
              <ScannersPage principal={principal} onInspectAttackPaths={handleInspectAttackPaths} />
            )}
            {currentNav.id === 'cloud' && (
              <CloudPage principal={principal} onInspectAttackPaths={handleInspectAttackPaths} />
            )}
            {currentNav.id === 'm365' && (
              <M365Page principal={principal} onInspectAttackPaths={handleInspectAttackPaths} />
            )}
            {currentNav.id === 'compliance' && (
              <CompliancePage
                onNavigate={openPage}
                onInspectAttackPaths={handleInspectAttackPaths}
                onPlanBenchmarkFix={(fixId) => planFix({ action_type: 'benchmark_fix', benchmark_fix_id: fixId })}
                canPlanHeal={principal.permissions.includes('heal:plan')}
                canAttest={principal.permissions.includes('compliance:attest')}
              />
            )}
            {currentNav.id === 'reports' && <ReportsPage canReadAudit={principal.permissions.includes('audit:read')} />}
            {currentNav.id === 'intune' && <IntunePage sample={demo} />}
            {currentNav.id === 'audit' && <AuditPage />}
            {currentNav.id === 'settings' && (
              <SettingsPage
                principal={principal}
                authConfig={authConfig}
                onSwitchPersona={handleDemoLogin}
              />
            )}
          </Suspense>
          </PageBoundary>
        </main>
      </div>
    </div>
  )
}
