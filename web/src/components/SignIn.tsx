import type { AuthConfig } from '../lib/types'
import { LogoBackdrop, LogoMark } from './Logo'
import { primary } from './styles'

export function SignIn({ config, problem, onChoosePerson }: { config: AuthConfig | null; problem: string; onChoosePerson: (id: string) => void }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      <header className="relative flex flex-col justify-between gap-10 overflow-hidden bg-navy px-6 py-8 text-on-navy sm:px-12 lg:py-12">
        <LogoBackdrop className="-right-[18%] top-[20%] hidden w-[95%] opacity-70 lg:block" />
        <div className="relative flex items-center gap-4">
          <LogoMark className="h-14 w-14" />
          <div>
            <h1 className="text-3xl font-semibold">Numbat</h1>
            <p className="mt-0.5 text-on-navy-2">Find what is vulnerable, and fix it</p>
          </div>
        </div>
        <p className="relative hidden max-w-sm text-sm text-on-navy-2 lg:block">
          Numbat runs on your organisation&apos;s own server. What it finds stays there unless you choose to send it somewhere.
        </p>
      </header>

      <main className="flex items-start justify-center bg-surface px-6 py-10 lg:items-center">
        <div className="w-full max-w-md">
          <h2 className="text-xl font-semibold text-ink">Sign in</h2>
          {problem && (
            <p role="alert" className="mt-4 rounded-md border border-critical-rule bg-critical-tint px-3 py-2 text-sm text-critical">
              {problem}
            </p>
          )}
          {config?.entra_oidc_enabled && (
            <a href="/api/v1/auth/oidc/login" className={`mt-6 w-full ${primary} py-2.5`}>
              Sign in with Microsoft
            </a>
          )}
          {config?.local_demo_auth_enabled && (
            <>
              <p className="mt-2 text-sm text-ink-2">This is a sample estate. Choose who to look around as.</p>
              <ul className="mt-5 divide-y divide-rule rounded-lg border border-rule-strong">
                {config.demo_personas.map((person) => (
                  <li key={person.id}>
                    <button
                      type="button"
                      onClick={() => onChoosePerson(person.id)}
                      className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left text-sm hover:bg-accent-tint"
                    >
                      <span>
                        <span className="block font-medium text-ink">{person.display_name}</span>
                        <span className="block text-xs text-muted">{person.title.replace(/\s*\([^)]*\)$/, '')}</span>
                      </span>
                      <span className="text-xs font-medium capitalize text-ink-2">{person.role}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      </main>
    </div>
  )
}
