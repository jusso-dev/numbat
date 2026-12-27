import { useEffect, useRef, useState } from 'react'
import { CONFIRM_SIGN_IN, type ConfirmSignInDetail } from '../lib/api'
import { button, primary } from './styles'

/** The small window and the page do not know each other after Microsoft's site was in between, so they talk over this. */
const CHANNEL = 'numbat-confirm-sign-in'

const PROBLEMS: Record<string, string> = {
  different: 'You signed in as somebody else. Use the account that you are signed in to Numbat with.',
  no_access: 'Your account does not have access to Numbat any more. Ask your Numbat administrator.',
  too_many_groups: 'Your account is in too many groups for Entra ID to list, so Numbat cannot tell which role you have. Ask your administrator to assign you an app role instead.',
  cancelled: 'The sign-in was cancelled.',
}

/** Asks somebody to sign in again before they approve a fix or change a setting, and then carries on with it. */
export function ConfirmSignIn() {
  const dialog = useRef<HTMLDialogElement>(null)
  const waiting = useRef<ConfirmSignInDetail | null>(null)
  const [problem, setProblem] = useState('')

  useEffect(() => {
    const ask = (e: Event) => {
      e.preventDefault()
      waiting.current = (e as CustomEvent<ConfirmSignInDetail>).detail
      setProblem('')
      dialog.current?.showModal()
    }
    const channel = new BroadcastChannel(CHANNEL)
    channel.onmessage = ({ data }) => {
      if (!waiting.current) return
      if (data !== 'ok') {
        setProblem(PROBLEMS[String(data)] ?? 'That did not work. Please try again.')
        return
      }
      waiting.current.confirmed()
      waiting.current = null
      dialog.current?.close()
    }
    window.addEventListener(CONFIRM_SIGN_IN, ask)
    return () => {
      window.removeEventListener(CONFIRM_SIGN_IN, ask)
      channel.close()
    }
  }, [])

  const open = () => {
    setProblem('')
    if (!window.open('/api/v1/auth/oidc/login?confirm=true', 'numbat-confirm', 'popup,width=520,height=700')) {
      setProblem('Your browser blocked the window. Allow it for this site, then try again.')
    }
  }

  return (
    <dialog
      ref={dialog}
      aria-label="Confirm your sign-in"
      onClose={() => {
        waiting.current?.notNow()
        waiting.current = null
      }}
      className="m-auto w-full max-w-md rounded-lg border border-rule bg-surface p-6 text-left shadow-xl backdrop:bg-navy/40"
    >
      <h3 className="text-base font-semibold text-ink">Confirm your sign-in</h3>
      <p className="mt-2 text-sm text-ink-2">
        You signed in a while ago. Before you approve fixes or change settings, Numbat checks with Microsoft that you still have your role. A small window opens, and usually closes by itself.
      </p>
      {problem && <p role="alert" className="mt-3 text-sm text-critical">{problem}</p>}
      <div className="mt-6 flex justify-end gap-3">
        <button type="button" onClick={() => dialog.current?.close()} className={button}>Not now</button>
        <button type="button" autoFocus onClick={open} className={primary}>Continue with Microsoft</button>
      </div>
    </dialog>
  )
}

/** What the small window shows when Microsoft sends it back. It tells the page, and closes if the browser lets it. */
export function SignInConfirmed({ result }: { result: string }) {
  useEffect(() => {
    const channel = new BroadcastChannel(CHANNEL)
    channel.postMessage(result)
    channel.close()
    window.close()
  }, [result])
  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-2 px-6 text-center">
      <h1 className="text-lg font-semibold text-ink">{result === 'ok' ? 'Thank you' : 'That did not work'}</h1>
      <p className="text-sm text-ink-2">{result === 'ok' ? 'You can close this window.' : 'Close this window. Numbat says what went wrong.'}</p>
    </main>
  )
}
