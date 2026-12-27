import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import { api } from '../lib/api'
import { ConfirmSignIn, SignInConfirmed } from './ConfirmSignIn'

const tooOld = () => new Response(JSON.stringify({ error: 'you signed in too long ago', code: 'confirm_sign_in' }), { status: 403 })
const fine = () => new Response(JSON.stringify({ job: { id: 'j' } }), { status: 200 })

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true }
  HTMLDialogElement.prototype.close = function () { this.open = false; this.dispatchEvent(new Event('close')) }
})
afterEach(() => vi.restoreAllMocks())

const approve = () => api.approveHealJob('j', { reason: '', changeTicketId: '', outsideWindow: false, selfApproval: false })

test('carries on with what somebody wanted to do, once Microsoft has confirmed them', async () => {
  const call = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(tooOld()).mockResolvedValueOnce(tooOld()).mockImplementation(async () => fine())
  const open = vi.spyOn(window, 'open').mockReturnValue(window)
  vi.spyOn(window, 'close').mockImplementation(() => {})
  render(<ConfirmSignIn />)
  const both = Promise.all([approve(), approve()]) // two at once need one confirmation

  fireEvent.click(await screen.findByRole('button', { name: 'Continue with Microsoft' }))
  expect(open).toHaveBeenCalledWith('/api/v1/auth/oidc/login?confirm=true', 'numbat-confirm', expect.stringContaining('popup'))
  render(<SignInConfirmed result="different" />)
  expect(await screen.findByRole('alert')).toHaveTextContent('signed in as somebody else')
  expect(call).toHaveBeenCalledTimes(2)
  render(<SignInConfirmed result="ok" />)
  await expect(both).resolves.toHaveLength(2)
  expect(call).toHaveBeenCalledTimes(4)
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
})

test('says why nothing happened when somebody does not want to', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => tooOld())
  render(<ConfirmSignIn />)
  const asked = approve()
  const refused = expect(asked).rejects.toThrow('You signed in too long ago.')
  const no = await screen.findByRole('button', { name: 'Not now' })
  act(() => no.click())
  await refused
})

test('an ordinary refusal does not ask for anything', async () => {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ error: 'your role cannot do this' }), { status: 403 }))
  render(<ConfirmSignIn />)
  await expect(approve()).rejects.toThrow('Your role cannot do this.')
  expect(screen.queryByRole('dialog')).toBeNull()
})
