import { expect, test, type Page } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { createHmac, generateKeyPairSync, sign } from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import os from 'node:os'
import path from 'node:path'

/**
 * The real server in production mode, with something that answers the way Entra ID does. The other tests use the sample estate,
 * where nobody signs in for real.
 */
const TENANT = '11111111-2222-3333-4444-555555555555'
const CLIENT = 'numbat-app'
const SECRET = 'only-for-this-test-and-long-enough-000001'
const binary = process.env.NUMBAT_SERVER_BIN ?? ''
const webDir = process.env.NUMBAT_WEB_DIR ?? path.resolve('dist')

const base64 = (s: string) => Buffer.from(s).toString('base64url')
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })

let entra: http.Server
let server: ChildProcess
let folder: string
let numbat: string
/** Who signs in next, and with which roles. */
let person = { oid: 'one', name: 'Alex Tran', preferred_username: 'alex.tran@agency.gov.au', roles: ['admin'] as string[] }
let hint: string | null = null

test.describe('Signing in with Microsoft', () => {
  test.skip(!binary, 'needs NUMBAT_SERVER_BIN, which deploy/scripts/verify.sh sets')

  test.beforeAll(async () => {
    let nonce: string | null = null
    entra = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const own = `http://localhost:${(entra.address() as AddressInfo).port}/${TENANT}`
      if (url.pathname.endsWith('/authorize')) {
        nonce = url.searchParams.get('nonce')
        hint = url.searchParams.get('login_hint')
        res.writeHead(302, { Location: `${url.searchParams.get('redirect_uri')}?code=c&state=${url.searchParams.get('state')}` }).end()
        return
      }
      res.setHeader('Content-Type', 'application/json')
      if (url.pathname.endsWith('/keys')) {
        res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k' }] }))
        return
      }
      const claims = { ...person, iss: `${own}/v2.0`, aud: CLIENT, tid: TENANT, nonce, exp: Math.floor(Date.now() / 1000) + 3600 }
      const input = `${base64(JSON.stringify({ alg: 'RS256', kid: 'k' }))}.${base64(JSON.stringify(claims))}`
      res.end(JSON.stringify({ id_token: `${input}.${sign('sha256', Buffer.from(input), privateKey).toString('base64url')}` }))
    })
    await new Promise<void>((ready) => entra.listen(0, 'localhost', ready))
    // A port that was free a moment ago.
    const probe = http.createServer().listen(0, '127.0.0.1')
    await new Promise((ready) => probe.once('listening', ready))
    const port = (probe.address() as AddressInfo).port
    await new Promise((done) => probe.close(done))

    folder = fs.mkdtempSync(path.join(os.tmpdir(), 'numbat-signin-'))
    numbat = `http://127.0.0.1:${port}`
    server = spawn(binary, [], {
      stdio: 'ignore',
      env: {
        PATH: process.env.PATH, HOME: folder, NUMBAT_ADDR: `127.0.0.1:${port}`, NUMBAT_DB_PATH: path.join(folder, 'numbat.db'), NUMBAT_WEB_DIR: webDir,
        NUMBAT_SESSION_SECRET: SECRET, NUMBAT_ENTRA_TENANT_ID: TENANT, NUMBAT_ENTRA_CLIENT_ID: CLIENT,
        NUMBAT_ENTRA_REDIRECT_URI: `${numbat}/api/v1/auth/oidc/callback`, NUMBAT_ENTRA_AUTHORITY_HOST: `http://localhost:${(entra.address() as AddressInfo).port}`,
      },
    })
    await expect.poll(async () => fetch(`${numbat}/api/v1/health`).then((r) => r.ok, () => false), { timeout: 20_000 }).toBe(true)
  })

  test.afterAll(() => {
    server?.kill()
    entra?.close()
    if (folder) fs.rmSync(folder, { recursive: true, force: true })
  })

  /** Makes the sign-in of this browser two hours old. Only somebody with the server's secret can do that. */
  async function twoHoursLater(page: Page) {
    const cookie = (await page.context().cookies()).find((c) => c.name === 'numbat_session')!
    const who = JSON.parse(Buffer.from(cookie.value.split('.')[0], 'base64url').toString())
    const body = base64(JSON.stringify({ ...who, iat: who.iat - 7200 }))
    await page.context().addCookies([{ ...cookie, value: `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}` }])
  }

  test('lets people in by their role, and asks Microsoft again before an old sign-in changes anything', async ({ page }) => {
    person = { ...person, roles: [] }
    await page.goto(numbat)
    await page.getByRole('link', { name: 'Sign in with Microsoft' }).click()
    await expect(page.getByRole('alert')).toContainText('Your account has not been given access to Numbat')

    person = { ...person, roles: ['admin'] }
    await page.getByRole('link', { name: 'Sign in with Microsoft' }).click()
    await page.getByRole('button', { name: 'Settings', exact: true }).click()
    const backUp = page.getByRole('button', { name: 'Back up now' })
    let made = 0 // counted here, because two in the same second have the same name
    page.on('response', (r) => {
      if (r.request().method() === 'POST' && r.url().endsWith('/settings/database-backups') && r.ok()) made++
    })
    await backUp.click()
    await expect.poll(() => made).toBe(1) // a new sign-in is enough
    await expect(page.getByRole('listitem').filter({ hasText: / MB$/ }).first()).toBeVisible()

    await twoHoursLater(page)
    const dialog = page.getByRole('dialog', { name: 'Confirm your sign-in' })
    const confirm = async () => {
      const [popup] = await Promise.all([page.waitForEvent('popup').catch(() => null), dialog.getByRole('button', { name: 'Continue with Microsoft' }).click()])
      return popup
    }
    await backUp.click()
    await dialog.getByRole('button', { name: 'Not now' }).click()
    await expect(page.getByText('You signed in too long ago to do this, so confirm your sign-in first.')).toBeVisible()
    expect(made).toBe(1)

    await backUp.click()
    await confirm()
    await expect(dialog).toBeHidden() // and it carries on by itself
    await expect.poll(() => made).toBe(2)
    expect(hint).toBe('alex.tran@agency.gov.au')

    // Their role is taken away while they are signed in.
    await twoHoursLater(page)
    person = { ...person, roles: [] }
    await backUp.click()
    await confirm()
    await expect(dialog.getByRole('alert')).toContainText('does not have access to Numbat any more')
    await dialog.getByRole('button', { name: 'Not now' }).click()
    await page.getByRole('button', { name: 'Overview', exact: true }).click()
    await expect(page.getByText('You have been signed out.')).toBeVisible()
  })
})
