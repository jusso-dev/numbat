import { expect, test, type Page } from '@playwright/test'
import axe from 'axe-core'

/**
 * Every page and tab, against the rules of WCAG 2.2 A and AA that a program can check, and the advice that goes with them. A
 * program finds less than half of what can be wrong, so this does not replace trying Numbat with a keyboard and a screen reader.
 */
const RULES = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']
const PAGES = ['Overview', 'Vulnerabilities', 'Attack paths', 'Endpoints', 'Scans', 'Cloud settings', 'Microsoft 365', 'Auto-Heal', 'Compliance', 'Reports', 'Audit log', 'Deploy agents', 'Settings']

async function problems(page: Page, where: string): Promise<string[]> {
  await page.evaluate(axe.source)
  const result = await page.evaluate((runOnly) => (window as unknown as { axe: typeof axe }).axe.run(document, { runOnly, resultTypes: ['violations'] }), RULES)
  return result.violations.flatMap((v) => v.nodes.map((n) => `${where}: ${v.help} (${v.id}): ${n.html.replace(/\s+/g, ' ').slice(0, 160)}`))
}

/** Waits until a page has loaded what it shows, and has stopped changing. */
async function settled(page: Page) {
  await expect(page.getByRole('status', { name: 'Loading' })).toHaveCount(0)
  await page.evaluate(
    () =>
      new Promise<void>((done) => {
        const watch = new MutationObserver(() => again())
        const finish = () => {
          watch.disconnect()
          done()
        }
        let timer = setTimeout(finish, 400)
        const again = () => {
          clearTimeout(timer)
          timer = setTimeout(finish, 400)
        }
        watch.observe(document.body, { subtree: true, childList: true, characterData: true })
      }),
  )
}

for (const [screen, width] of [['a computer', 1280], ['a phone', 390]] as const) {
  test(`everybody can use every page on ${screen}`, async ({ browser, baseURL }) => {
    test.setTimeout(150_000)
    // The policy of the server would stop the checker, which runs inside the page.
    const context = await browser.newContext({ baseURL, viewport: { width, height: 900 }, bypassCSP: true, reducedMotion: 'reduce' })
    const page = await context.newPage()
    const found: string[] = []
    let views = 0
    const check = async (where: string) => {
      found.push(...(await problems(page, where)))
      views++
    }

    await page.goto('/')
    const person = page.getByRole('button', { name: /Claire Henderson/i })
    await expect(person).toBeVisible()
    await check('Sign in')
    await person.click()
    for (const name of PAGES) {
      const item = page.getByRole('navigation', { name: 'Main' }).getByRole('button', { name, exact: true })
      if (width < 1280) {
        await page.getByRole('button', { name: 'Open menu' }).click()
        await expect(item).toBeVisible()
        if (name === 'Overview') await check('Menu')
      }
      await item.click()
      await expect(page.getByRole('heading', { level: 1, name })).toBeVisible()
      await settled(page)
      const tabs = await page.getByRole('tab').all()
      for (const tab of tabs.length > 0 ? tabs : [null]) {
        await tab?.click()
        await settled(page)
        await page.evaluate(() => document.querySelectorAll('main details').forEach((d, i) => ((d as HTMLDetailsElement).open ||= i < 6)))
        await check(tab ? `${name}, ${await tab.textContent()}` : name)
      }
    }
    if (width >= 1280) {
      await page.keyboard.press('ControlOrMeta+k')
      await expect(page.getByRole('dialog')).toBeVisible()
      await check('Search')
    }
    await context.close()
    expect(views).toBeGreaterThan(30) // or it has not seen the tabs
    expect([...new Set(found)]).toEqual([])
  })
}
