import { expect, test, type Page } from '@playwright/test'

/** Picks a format from a Download button. */
const pickDownload = async (page: Page, format: string | RegExp, button = 'Download') => {
  const [file] = await Promise.all([
    page.waitForEvent('download'),
    (async () => {
      await page.getByRole('button', { name: button, exact: true }).click()
      await page.locator('[popover]:popover-open').getByText(format).click()
    })(),
  ])
  return file
}
const menu = (page: Page) => page.getByRole('navigation', { name: 'Main' })
const openPage = (page: Page, name: string) => menu(page).getByRole('button', { name, exact: true }).click()

/** Switches to another sample person and goes back to Auto-Heal. */
const healAs = async (page: Page, name: RegExp) => {
  await openPage(page, 'Settings')
  await page.getByRole('button', { name }).click()
  await openPage(page, 'Auto-Heal')
}

test.describe('Numbat', () => {
  test('starts with what needs attention, and leads to it', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Numbat' })).toBeVisible()
    await page.getByRole('button', { name: /Liam Callaghan/i }).click()
    await expect(page.getByRole('heading', { name: 'Needs attention' })).toBeVisible()
    await expect(page.getByText(/updates are overdue/)).toBeVisible()
    await expect(page.getByText(/critical attack paths/)).toBeVisible()
    await expect(page.getByRole('meter', { name: 'Disk encrypted' })).toBeVisible()
    // The numbers show which way they are moving
    await expect(page.getByRole('img', { name: /^Vulnerabilities over time/ })).toBeVisible()
    await expect(page.getByText(/^The best 5 fixes together would take critical paths from \d+ to \d+\.$/)).toBeVisible()

    // A recommended fix opens the paths it breaks
    const fixes = page.locator('section', { has: page.getByRole('heading', { name: 'Fixes that break the most attack paths' }) })
    await fixes.getByRole('listitem').first().getByRole('button').click()
    await expect(page.getByTestId('path').getByText('How it could happen')).toBeInViewport()

    await openPage(page, 'Overview')
    await page.getByRole('button', { name: 'See attack paths' }).click()
    await expect(page.getByRole('heading', { name: /ways an attacker could reach something important/ })).toBeVisible()
  })

  test('finds an endpoint or a CVE, and opens it', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await page.getByRole('button', { name: 'Search', exact: true }).click()
    const search = page.getByRole('combobox', { name: 'Search Numbat' })
    await search.fill('syd-exec')
    await page.getByRole('option', { name: /^SYD-EXEC-LT04/ }).first().click()
    await expect(page.getByRole('heading', { name: 'SYD-EXEC-LT04' })).toBeVisible()
    // The keyboard does it all too
    await page.keyboard.press('ControlOrMeta+k')
    await search.fill('chrome')
    await expect(page.getByRole('option', { name: /^CVE-2024-7971/ })).toBeVisible()
    await search.press('Enter')
    await expect(page.getByRole('searchbox', { name: 'Search' })).toHaveValue(/^CVE-/)
    await expect(page.getByTestId('finding').first()).toContainText('Google Chrome')
  })

  test('asks for a fix, has someone else approve it, rolls it out by group, stops on failure and keeps a record', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Liam Callaghan/i }).click()

    // Every stage has something in it, and the rollout that failed comes first.
    await openPage(page, 'Auto-Heal')
    await expect(page.getByTestId('rollout').first()).toContainText('Stopped after failures')
    await expect(page.getByTestId('finished-fix').first()).toContainText('5 changed and confirmed')

    // Another page hands over a fix, and what it would change is shown before it can be asked for.
    await openPage(page, 'Vulnerabilities')
    await page.getByRole('tab', { name: /Updates to install/ }).click()
    await page.getByRole('searchbox', { name: 'Search' }).fill('Google Chrome')
    const chrome = page.getByTestId('update').first()
    await chrome.getByRole('button', { name: /Google Chrome/ }).click()
    await expect(chrome.getByRole('columnheader', { name: 'Installed' })).toBeVisible()
    await chrome.getByRole('button', { name: 'Fix with Auto-Heal' }).click()
    const result = page.getByRole('region', { name: 'What this would change' })
    await expect(result).toContainText(/This would change \d+ endpoints/)
    await expect(result).toContainText('winget upgrade --id Google.Chrome')
    await page.getByLabel('When', { exact: true }).selectOption('now')
    await expect(result).toHaveCount(0)
    await page.getByRole('button', { name: 'Show what this would change' }).click()
    await page.getByRole('button', { name: 'Ask for approval' }).click()
    await expect(page.getByText('Asked for. Someone else has to approve it before anything changes.')).toBeVisible()
    const rollout = page.getByTestId('rollout').filter({ hasText: 'Update Google Chrome' })
    await expect(rollout).toContainText('You asked for this, so someone else has to approve it.')
    await expect(rollout.getByRole('button', { name: 'Approve' })).toHaveCount(0)

    await healAs(page, /David Patel/i)
    await rollout.getByLabel(/^Change ticket/).fill('CHG0048291')
    // The requester wanted it now, but only the approver can skip the maintenance window. None is needed while one is open.
    const early = rollout.getByLabel(/^Do not wait for the maintenance window/)
    if (await early.isVisible()) {
      await expect(rollout).toContainText('liam.callaghan@southerncross.gov.au asked for it to start sooner.')
      await early.check()
      await expect(rollout.getByRole('button', { name: 'Approve' })).toBeDisabled()
      await rollout.getByLabel(/^Reason/).fill('Attackers are using this flaw now')
    }
    await rollout.getByRole('button', { name: 'Approve' }).click()
    await expect(page.getByText(/^Approved\. Canary endpoints get it/)).toBeVisible()

    await healAs(page, /Claire Henderson/i)
    await rollout.getByRole('button', { name: 'Run it on the sample endpoints' }).click()
    await expect(rollout).toContainText('Ready for the next group')
    await expect(rollout).toContainText('1 changed and confirmed')
    await rollout.getByRole('button', { name: 'Start pilot' }).click()
    await rollout.getByRole('button', { name: 'Pause' }).click()
    await expect(rollout.getByRole('button', { name: 'Run it on the sample endpoints' })).toHaveCount(0)
    await rollout.getByRole('button', { name: 'Resume' }).click()
    await rollout.getByRole('button', { name: 'Show me a failure' }).click()
    await expect(rollout).toContainText('Stopped after failures')
    await expect(rollout).toContainText('the installer stopped with exit code 1603')
    await rollout.getByRole('button', { name: 'Try the failed endpoints again' }).click()
    await expect(rollout).toContainText('Running')
    await rollout.getByRole('button', { name: 'Stop for good' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Stop it' }).click()
    await expect(rollout).toHaveCount(0)

    // The record says who asked and who approved, and Numbat can confirm a copy of it later.
    const finished = page.getByTestId('finished-fix').filter({ hasText: 'Update Google Chrome' })
    await finished.locator('summary').click()
    await expect(finished).toContainText('Change ticket CHG0048291')
    const [record] = await Promise.all([page.waitForEvent('download'), finished.getByRole('button', { name: 'Download the change record' }).click()])
    expect(record.suggestedFilename()).toMatch(/^numbat-change-record-.*\.md$/)
    await openPage(page, 'Reports')
    await page.getByLabel('Choose a file').setInputFiles(await record.path())
    await expect(page.getByText(/is exactly as Numbat made it for claire\.henderson/)).toBeVisible()

    await openPage(page, 'Settings')
    await page.getByRole('tab', { name: 'Alerts' }).click()
    await expect(page.getByText('Rollout stopped after failures: Update Google Chrome').first()).toBeVisible()
  })

  test('sets when fixes may run, keeps fixes to use again, and raises tickets', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Auto-Heal')

    await page.getByRole('tab', { name: 'Maintenance windows and tickets' }).click()
    await page.getByRole('button', { name: 'Add a window' }).click()
    await page.getByLabel('Name', { exact: true }).fill('Perth weekends')
    await page.getByLabel('Sat', { exact: true }).check()
    await page.getByLabel('Sun', { exact: true }).check()
    await page.getByLabel('Time zone').selectOption('Australia/Perth')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('Saturday and Sunday, 10 pm to 5 am the next day, Perth time')).toBeVisible()
    const windowsCard = page.locator('li', { has: page.getByRole('heading', { name: 'Perth weekends' }) })
    await windowsCard.getByRole('button', { name: 'Turn off' }).click()
    await expect(windowsCard.getByText('Turned off')).toBeVisible()
    await windowsCard.getByRole('button', { name: 'Delete' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Delete it' }).click()
    await expect(windowsCard).toHaveCount(0)
    // A saved fix relies on this one, so it stays.
    await page.locator('li', { has: page.getByRole('heading', { name: 'Tuesday and Thursday nights' }) }).getByRole('button', { name: 'Delete' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Delete it' }).click()
    await expect(page.getByRole('alert')).toContainText('uses this window')

    await page.getByRole('button', { name: 'Add ticketing system' }).click()
    await page.getByLabel('Name', { exact: true }).fill('Enterprise ServiceNow')
    await page.getByLabel('Address', { exact: true }).fill('https://agency.service-now.com')
    await page.getByLabel('User name').fill('numbat')
    await page.getByLabel(/Password or OAuth token/).fill('not-a-real-password')
    await page.getByRole('button', { name: 'Add', exact: true }).click()
    await expect(page.getByText('ServiceNow, https://agency.service-now.com/...')).toBeVisible()
    await page.getByRole('button', { name: 'Raise a test ticket in Enterprise ServiceNow' }).click()
    await expect(page.getByText('Numbat test ticket')).toBeVisible()

    await page.getByRole('tab', { name: 'New fix' }).click()
    await page.getByLabel('What to do').selectOption('Change a Windows setting')
    await page.getByLabel('Setting', { exact: true }).selectOption('Turn on Controlled folder access')
    await page.getByRole('button', { name: 'Show what this would change' }).click()
    await expect(page.getByText(/^It stops \d+ attack paths?\.$/)).toBeVisible()
    await page.getByRole('button', { name: 'Save it to use again' }).click()
    await page.getByLabel('Name', { exact: true }).fill('Ransomware protection')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    await page.getByRole('button', { name: 'Request this fix: Ransomware protection' }).click()
    await expect(page.getByLabel('Setting', { exact: true })).toHaveValue('enable_controlled_folder_access')
    await expect(page.getByRole('region', { name: 'What this would change' })).toBeVisible()
  })

  test('shows what is wrong with each endpoint, hands fixes to Auto-Heal, and lists all software', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Endpoints')

    // The endpoint in most trouble comes first, with the reasons.
    const worst = page.getByTestId('endpoint').first()
    await expect(worst).toContainText('SYD-EXEC-LT04')
    await expect(worst).toContainText('Its disk is not encrypted')
    await worst.getByRole('button', { name: /attack paths through SYD-EXEC-LT04/ }).click()
    await expect(page.getByLabel('Search paths')).toHaveValue('SYD-EXEC-LT04')
    await expect(page.getByTestId('path').first()).toBeVisible()

    // Changing several at once
    await openPage(page, 'Endpoints')
    await page.getByLabel('Choose SYD-EXEC-LT04').check()
    await page.getByLabel('Choose CBR-FIN-LT01').check()
    await expect(page.getByText('2 endpoints chosen')).toBeVisible()
    await page.getByLabel('Add a tag').fill('refresh-2027')
    await page.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('Changed 2 endpoints.')).toBeVisible()
    await page.getByRole('searchbox', { name: 'Search' }).fill('refresh-2027')
    await expect(page.getByTestId('endpoint')).toHaveCount(2)

    // One endpoint: its report, its tags, and a fix for it alone
    await page.getByRole('button', { name: 'SYD-EXEC-LT04', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'SYD-EXEC-LT04' })).toBeFocused()
    await expect(page.getByRole('heading', { name: 'What to update or remove' })).toBeVisible()
    await expect(page.getByText('Adobe Flash Player NPAPI').first()).toBeVisible()
    const [report] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download a report' }).click()])
    expect(report.suggestedFilename()).toBe('numbat-syd-exec-lt04.html')
    await page.getByRole('textbox', { name: 'Important for' }).fill('Cabinet papers')
    await page.getByRole('button', { name: 'Add', exact: true }).first().click()
    await page.getByRole('button', { name: 'Remove cabinet papers' }).click()
    await expect(page.getByRole('button', { name: 'Remove cabinet papers' })).toHaveCount(0)
    await page.getByRole('button', { name: 'Fix with Auto-Heal: Controlled folder access is off' }).click()
    await expect(page.getByLabel('Setting', { exact: true })).toHaveValue('enable_controlled_folder_access')
    await expect(page.getByLabel('Only SYD-EXEC-LT04')).toBeChecked()
    await expect(page.getByRole('region', { name: 'What this would change' })).toContainText('This would change 1 endpoint')

    // What an endpoint offers to the network
    await openPage(page, 'Endpoints')
    await page.getByRole('button', { name: 'CBR-APP-LNX01', exact: true }).click()
    await expect(page.getByText(/^5432 TCP.*open to the network$/)).toBeVisible()

    await openPage(page, 'Endpoints')
    await page.getByRole('tab', { name: /^Software/ }).click()
    await expect(page.getByTestId('app').first()).toContainText('No longer supported')
    const [sbom] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download as an SBOM' }).click()])
    expect(sbom.suggestedFilename()).toBe('numbat-software.cdx.json')
  })

  test('joins the two records of an endpoint that was set up again', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await expect(page.getByRole('heading', { name: 'Needs attention' })).toBeVisible()
    const made = await page.request.post('/api/v1/intune/tokens', { data: { name: 'Adelaide', default_ring: 'pilot', allow_auto_heal: false, ttl_days: 7 } })
    const { plaintext_token: token } = await made.json()
    const enrol = async () => {
      const res = await page.request.post('/api/v1/agent/enrol', { data: { protocol_version: '1.0', enrolment_token: token, hostname: 'ADL-LT77', os: 'windows', arch: 'amd64', serial_number: 'SER77' } })
      expect(res.status()).toBe(201)
    }
    await enrol()
    await page.waitForTimeout(2100) // times are kept to the second
    await enrol()

    await page.goto('/endpoints?search=adl-lt77')
    await expect(page.getByTestId('endpoint')).toHaveCount(2)
    await page.getByTestId('endpoint').filter({ hasText: 'It enrolled again, and its older record is still here' }).getByRole('button', { name: 'ADL-LT77' }).click()
    await page.getByRole('button', { name: 'Join the records' }).click()
    await expect(page.getByRole('dialog')).toContainText('Numbat cannot prove that they are the same')
    await page.getByRole('dialog').getByRole('button', { name: 'Join', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'It enrolled again' })).toHaveCount(0)
    await page.getByRole('button', { name: 'All endpoints' }).click()
    await page.getByRole('searchbox', { name: 'Search' }).fill('adl-lt77')
    await expect(page.getByTestId('endpoint')).toHaveCount(1)
  })

  test('scans a website for real, says what changed, and keeps scanning it', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Scans')

    // The sample portal has something new and something fixed, and an open port leads to an attack path.
    const portal = page.getByTestId('scan-target').filter({ hasText: 'portal.southerncross.gov.au' }).first()
    await expect(portal).toContainText('1 new, 1 fixed')
    await portal.getByRole('button', { name: /^Show results/ }).click()
    await expect(portal).toContainText('New since the scan before')
    await portal.getByRole('button', { name: 'See where this could lead' }).click()
    await expect(page.getByLabel('Search paths')).toHaveValue('portal.southerncross.gov.au')
    await expect(page.getByTestId('path').first()).toBeVisible()

    // A name that does not exist is an error, never a clean result.
    await openPage(page, 'Scans')
    await page.getByRole('button', { name: 'New scan' }).click()
    await page.getByLabel('Name or address').fill('not a host')
    await page.getByRole('button', { name: 'Scan', exact: true }).click()
    await expect(page.getByRole('alert')).toContainText('is not a host name or address')

    // Numbat scans itself, over plain HTTP.
    const site = new URL(page.url()).origin
    await page.getByLabel('A website').check()
    await page.getByLabel('Address', { exact: true }).fill(site)
    await page.getByLabel('Repeat').selectOption('Every day')
    await page.getByRole('button', { name: 'Scan', exact: true }).click()
    await expect(page.getByText(`Scanned ${site}. Found 1 high.`)).toBeVisible()
    const own = page.getByTestId('scan-target').filter({ hasText: site })
    await expect(own).toContainText('Every day. Next')
    await own.getByRole('button', { name: /^Scan again/ }).click()
    await expect(own).toContainText('Nothing has changed since the scan before.')
    await own.getByRole('button', { name: /^Show results/ }).click()
    await expect(own.getByRole('heading', { name: 'The site works without encryption' })).toBeVisible()
    await own.getByRole('button', { name: 'Remove', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Remove it' }).click()
    await expect(own).toHaveCount(0)

    // On a network, the machines nobody looks after come first.
    const network = page.getByTestId('scan-target').filter({ hasText: '10.42.10.0/24' })
    await expect(network).toContainText('2 machines nobody has enrolled')
    await network.getByRole('button', { name: /^Show results/ }).click()
    await expect(network.getByRole('heading', { level: 4 }).first()).toHaveText('10.42.10.50')
    await expect(network.getByRole('heading', { name: 'CBR-FIN-LT01 (10.42.10.21)' })).toBeVisible()
  })

  test('shows who did what in the audit log, finds it again, and hands it to an auditor', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Auto-Heal')
    await page.getByTestId('rollout').filter({ hasText: 'Update 7-Zip' }).getByRole('button', { name: 'Reject' }).click()
    await expect(page.getByText('Rejected. Nothing was changed.')).toBeVisible()

    await openPage(page, 'Audit log')
    await expect(page.getByRole('heading', { name: /^All [\d,]+ entries match$/ })).toBeVisible()
    const newest = page.getByTestId('audit-entry').first()
    await expect(newest).toContainText('claire.henderson@southerncross.gov.au')
    await expect(newest).toContainText('Rejected the fix "Update 7-Zip"')
    await newest.getByRole('button', { name: /show details of entry/ }).click()
    await expect(page.getByText(/^heal\.job\.rejected on heal_job/)).toBeVisible()

    await page.getByLabel('About').selectOption('Signing in')
    await expect(page.getByTestId('audit-entry').first()).toContainText('Signed in')
    await page.getByLabel('Only what failed or was refused').check()
    await expect(page.getByText('Nothing matches.')).toBeVisible()
    await page.getByRole('button', { name: 'Clear' }).click()

    const report = await pickDownload(page, 'Integrity report, for an auditor')
    expect(report.suggestedFilename()).toBe('numbat-audit-integrity.md')
    // Taking a copy of the log is in the log.
    await page.getByRole('searchbox', { name: 'Search' }).fill('integrity report')
    await expect(page.getByTestId('audit-entry').first()).toContainText('Downloaded the audit log')
  })

  test('explains each vulnerability, and only lets the right person accept a risk, with a reason and an end', async ({ page }) => {
    await page.goto('/')
    // The person who patches cannot also decide not to.
    await page.getByRole('button', { name: /Liam Callaghan/i }).click()
    await openPage(page, 'Vulnerabilities')
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByRole('searchbox', { name: 'Search' }).fill('CVE-2025-0411')
    const finding = page.getByTestId('finding').first()
    await expect(finding).toContainText('7-Zip')
    await finding.getByRole('button', { name: /^Show details/ }).click()
    await expect(page.getByText('Attackers are using it. It is on the list that CISA keeps.')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Fix with Auto-Heal' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Accept the risk' })).toHaveCount(0)

    await openPage(page, 'Settings')
    await page.getByRole('button', { name: /David Patel/i }).click()
    await openPage(page, 'Vulnerabilities')
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByRole('searchbox', { name: 'Search' }).fill('CVE-2025-0411')
    await expect(finding).toContainText('CVE-2025-0411')
    const before = await page.getByTestId('finding').count()
    await finding.getByRole('button', { name: /^Show details/ }).click()
    await page.getByRole('button', { name: 'Accept the risk' }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText('Attackers are using this one.')
    await dialog.getByLabel('Why it cannot be fixed yet').fill('Month end. The finance team needs this version until 3 January.')
    await dialog.getByLabel(/^What protects you/).fill('Defender blocks files from the internet in archives')
    await dialog.getByLabel('For how long').selectOption('14 days')
    await dialog.getByRole('button', { name: 'Accept the risk' }).click()
    await expect(page.getByText(/^Accepted the risk of CVE-2025-0411 on .* until /)).toBeVisible()
    await page.getByRole('searchbox', { name: 'Search' }).fill('CVE-2025-0411')
    await expect(page.getByTestId('finding')).toHaveCount(before - 1)

    await page.getByRole('tab', { name: 'Accepted risks (1)' }).click()
    await expect(page.getByTestId('accepted')).toContainText('Accepted by david.patel@southerncross.gov.au')
    await page.getByRole('button', { name: 'Stop accepting' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Stop accepting' }).click()
    await expect(page.getByText('CVE-2025-0411 counts again.')).toBeVisible()

    // What is on the screen is what gets downloaded, and a CVE leads to its attack paths.
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByLabel('Part of an attack path').check()
    const sarif = await pickDownload(page, 'For other security tools (SARIF)')
    expect(sarif.suggestedFilename()).toBe('numbat-vulnerabilities.sarif.json')
    await page.getByRole('button', { name: /^Part of \d+ attack paths?$/ }).first().click()
    await expect(page.getByLabel('Search paths')).toHaveValue(/^CVE-/)
    await expect(page.getByTestId('path').first()).toBeVisible()
  })

  test('checks every endpoint for a warning that the public databases do not have yet', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Maya Nguyen/i }).click()
    await openPage(page, 'Vulnerabilities')
    await page.getByRole('tab', { name: 'Vulnerability data' }).click()
    await expect(page.getByText(/^This sample estate uses/)).toBeVisible()
    await page.getByRole('button', { name: 'Add a warning of your own' }).click()
    await page.getByLabel('Its number').fill('ACSC-2026-004')
    await page.getByLabel('What is wrong').fill('Extensions can run code outside Visual Studio Code')
    await page.getByLabel('Software', { exact: true }).fill('Visual Studio Code')
    await page.getByLabel(/^First safe version/).fill('1.99.0')
    await page.getByRole('button', { name: 'Add it and check every endpoint' }).click()
    await expect(page.getByText(/^Added ACSC-2026-004, and checked every endpoint for it\./)).toBeVisible()
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByRole('searchbox', { name: 'Search' }).fill('ACSC-2026-004')
    await expect(page.getByTestId('finding')).toHaveCount(2)
  })

  test('keeps the page, tab, filters and open endpoint in the address', async ({ page }) => {
    await page.goto('/endpoints?search=syd-exec')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await expect(page.getByTestId('endpoint')).toHaveCount(1)
    await page.getByTestId('endpoint').getByText('Pilot').click() // anywhere on the row
    await expect(page.getByRole('heading', { name: 'SYD-EXEC-LT04' })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('heading', { name: 'SYD-EXEC-LT04' })).toBeVisible()
    await page.goBack()
    await expect(page.getByRole('searchbox', { name: 'Search' })).toHaveValue('syd-exec')

    await openPage(page, 'Vulnerabilities')
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByRole('combobox', { name: 'Risk' }).selectOption('Critical')
    await expect(page).toHaveURL(/\/vulnerabilities\?tab=findings&risk=extreme$/) // its name in the API
    await page.reload()
    await expect(page.getByRole('tab', { name: 'All vulnerabilities' })).toHaveAttribute('aria-selected', 'true')
    await expect(page.getByRole('combobox', { name: 'Risk' })).toHaveValue('extreme')
    await page.goBack()
    await expect(page.getByRole('heading', { name: 'Endpoints', level: 1 })).toBeVisible()
  })

  test('gives auditors and viewers what they need, and nothing they could change', async ({
    page,
  }) => {
    await page.goto('/')

    // An auditor reads the audit log and can take the evidence, but cannot change anything
    await page.getByRole('button', { name: /External Assessor/i }).click()
    await openPage(page, 'Audit log')
    await expect(page.getByRole('heading', { name: /entries match$/ })).toBeVisible()
    await openPage(page, 'Reports')
    await expect(page.getByRole('button', { name: 'Download evidence pack' })).toBeVisible()
    await expect(menu(page).getByRole('button', { name: 'Deploy agents', exact: true })).toHaveCount(0)

    // A viewer sees neither the audit log nor the evidence pack that contains it
    await openPage(page, 'Settings')
    await page.getByRole('button', { name: /Priya Shah/i }).click()
    await page.getByRole('button', { name: 'Account: Priya Shah' }).click()
    await expect(page.getByText('priya.shah@southerncross.gov.au').first()).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(menu(page).getByRole('button', { name: 'Deploy agents', exact: true })).toHaveCount(0)
    await expect(menu(page).getByRole('button', { name: 'Audit log', exact: true })).toHaveCount(0)
    await openPage(page, 'Reports')
    await expect(page.getByRole('button', { name: 'Preview' })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Download evidence pack' })).toHaveCount(0)

    // They can read about vulnerabilities, and change nothing
    await openPage(page, 'Vulnerabilities')
    await expect(page.getByTestId('update').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Fix with Auto-Heal' })).toHaveCount(0)
    await page.getByRole('tab', { name: 'All vulnerabilities' }).click()
    await page.getByTestId('finding').first().getByRole('button', { name: /^Show details/ }).click()
    await expect(page.getByText('What to do', { exact: true })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Accept the risk' })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Fix with Auto-Heal' })).toHaveCount(0)
  })

  test('explains attack paths, plans the fixes that close them, and records who owns or accepts each one', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Attack paths')
    // Other tests may have fixed something in the same estate, so count from what is there
    const heading = page.getByRole('heading', { name: /ways an attacker could reach something important/ })
    const total = Number(/\d+/.exec((await heading.textContent()) ?? '')?.[0])
    expect(total).toBeGreaterThan(15)

    // A path says how it works and what breaks it
    const leak = page.getByTestId('path').filter({ hasText: 'A leaked secret for the app Legacy HR Sync Automation' })
    await leak.getByRole('button').first().click()
    await expect(leak.getByText('They sign in as the app. Nobody is asked for MFA.')).toBeVisible()
    await expect(leak.getByRole('heading', { name: 'This breaks it' })).toBeVisible()
    const [runbook] = await Promise.all([page.waitForEvent('download'), leak.getByRole('button', { name: 'Download as a runbook' }).click()])
    expect(runbook.suggestedFilename()).toMatch(/^numbat-runbook-.*\.md$/)

    // Somebody owns it
    await leak.getByRole('button', { name: 'Make someone responsible' }).click()
    await leak.getByLabel('Who is responsible?').fill('identity.team@southerncross.gov.au')
    await leak.getByRole('button', { name: 'Save' }).click()
    await expect(leak.getByText(/identity\.team@southerncross\.gov\.au is responsible\. Not started\./)).toBeVisible()
    await page.getByLabel('Who is responsible', { exact: true }).selectOption('nobody')
    await expect(leak).toHaveCount(0)
    await page.getByLabel('Who is responsible', { exact: true }).selectOption('all')
    await leak.getByRole('button', { name: 'Change who is responsible' }).click()
    await leak.getByRole('button', { name: 'Remove' }).click()
    await expect(leak.getByRole('button', { name: 'Make someone responsible' })).toBeVisible()

    // Accepting the risk takes it off the list until it expires or somebody changes their mind
    await leak.getByRole('button', { name: 'Accept the risk for now' }).click()
    await leak.getByLabel('Why is it acceptable?').fill('The app is replaced on 15 January')
    await leak.getByRole('button', { name: 'Accept the risk', exact: true }).click()
    await expect(heading).toContainText(`There are ${total - 1} ways`)
    await page.getByRole('tab', { name: 'History' }).click()
    await expect(page.getByText('The app is replaced on 15 January')).toBeVisible()
    await page.getByRole('button', { name: 'Stop accepting it' }).click()
    await expect(heading).toContainText(`There are ${total} ways`)

    // Choosing fixes shows what they would achieve together, and plans them without changing anything
    await page.getByRole('tab', { name: 'Fixes' }).click()
    await page.getByRole('button', { name: 'Choose the best five for me' }).click()
    await expect(page.getByText(new RegExp(`These 5 fixes would close \\d+ of ${total} paths`))).toBeVisible()
    await page.getByRole('button', { name: 'Clear' }).click()
    await page.getByRole('button', { name: /^Show all \d+$/ }).click()
    await page.getByRole('checkbox', { name: /Adobe Flash Player NPAPI/ }).check()
    await expect(page.getByText(`This fix would close 1 of ${total} paths`)).toBeVisible()
    await page.getByRole('button', { name: 'Plan with Auto-Heal' }).click()
    await expect(page.getByText(/1 plan ready to review in Auto-Heal\. Nothing has changed yet\./)).toBeVisible()
    for (const [format, file] of [['Change request', 'numbat-change-request.md'], ['Azure DevOps (CSV)', 'numbat-attack-path-work-items-ado.csv'], ['Jira (CSV)', 'numbat-attack-path-work-items-jira.csv']]) {
      expect((await pickDownload(page, format, 'Download these fixes')).suggestedFilename()).toBe(file)
    }

    // Turning off one kind of path removes it, and turning it back on brings it back
    await page.getByRole('tab', { name: 'What to look for' }).click()
    await page.getByLabel('Devices on the network that nobody manages').uncheck()
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(heading).toContainText(`There are ${total - 2} ways`)
    await page.getByLabel('Devices on the network that nobody manages').check()
    await page.getByRole('button', { name: 'Save' }).click()
    await expect(heading).toContainText(`There are ${total} ways`)

    // Checks are kept, with what changed
    await page.getByRole('button', { name: 'Check again' }).click()
    await expect(page.getByText(/^Checked\./)).toBeVisible()
    await page.getByRole('tab', { name: 'History' }).click()
    await expect(page.getByRole('row').nth(1)).toBeVisible()
    for (const [format, file] of [[/HTML/, 'numbat-attack-paths-summary.html'], [/SARIF/, 'numbat-attack-paths.sarif.json'], [/ATT&CK Navigator/, 'numbat-attack-navigator.json']] as Array<[RegExp, string]>) {
      expect((await pickDownload(page, format)).suggestedFilename()).toBe(file)
    }
  })

  test('shows what is wrong in Microsoft 365, who and what it affects, and what to do', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Microsoft 365')
    await expect(page.getByRole('heading', { name: /^19 of 94 checks need attention$/ })).toBeVisible()
    await expect(page.getByTestId('failed-check').first()).toContainText('Critical')
    await expect(page.getByText('There is a policy, but it only reports. It does not stop anyone.').first()).toBeVisible()
    const m365Domain = page.locator('#m365-domain-filter')
    const m365Search = page.locator('#m365-search-filter')
    await m365Domain.selectOption('SharePoint & OneDrive')
    await m365Search.fill('anonymous')
    await expect(page.getByTestId('failed-check')).toHaveCount(1)
    await expect(page.getByTestId('failed-check').first()).toContainText(/anonymous/i)
    await page.getByRole('button', { name: 'Clear filters' }).click()
    await expect(m365Domain).toHaveValue('')
    await expect(m365Search).toHaveValue('')
    await expect(page.getByText('75 checks pass')).toBeVisible()
    await page.getByText('75 checks pass').click()
    await expect(page.getByText('Block old sign-in methods that skip MFA')).toBeVisible()
    await expect(page.getByText('Required for everyone, in every app.')).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Microsoft Secure Score improvement actions' })).toBeVisible()

    await page.getByRole('tab', { name: 'Identity' }).click()
    await expect(page.getByRole('row', { name: /Legacy Domain Admin.*Global Administrator.*All the time/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Temporary Contractor.*Password only.*No MFA/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Legacy HR Sync Automation.*Can take over the tenant.*412 days/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Admin consent workflow.*Enabled \(2 reviewer scopes\)/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Security Defaults.*Disabled \(Conditional Access active\)/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Cloud-managed password expiration.*Never expire/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Microsoft 365 group creation.*Restricted/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Custom banned password list.*Enabled/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Trusted IP named locations.*Tightly scoped/ })).toBeVisible()
    await expect(page.getByText('No non-Microsoft tenant-wide OAuth grants hold high-risk scopes.')).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Entra ID risky users' })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Entra ID risky workload identities' })).toBeVisible()
    await expect(page.getByRole('row', { name: /MFA on activation.*Required/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /App credential policy.*P180D/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /MFA required to join or register devices.*Required/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Users allowed to Entra join.*Selected users or groups/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Device quota per user.*10 devices/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Users can create Entra ID tenants.*Blocked/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Users can create security groups.*Blocked/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Legacy MSOnline PowerShell.*Blocked/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /BitLocker recovery keys \(self-service\).*Blocked/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Email-verified join and viral sign-up.*Blocked/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Unified authentication methods policy.*Complete/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Microsoft Authenticator push context.*App name and location enabled/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /System-preferred MFA.*Enabled for all users/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Temporary Access Pass.*One-time use \(max 60 min\)/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Web idle session timeout.*01:00:00 \(60 min\)/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Default inbound B2B direct connect.*Blocked for unlisted external organisations/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Default inbound MFA and device trust.*Not trusted for unlisted external organisations/ })).toBeVisible()
    const policy = page.getByTestId('policy').filter({ hasText: 'Require administrators to use MFA that resists phishing' })
    await policy.locator('summary').click()
    await expect(policy.getByText(/enabledForReportingButNotEnforced/)).toBeVisible()
    const [script] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download a script that adds them' }).click()])
    expect(script.suggestedFilename()).toBe('Deploy-NumbatCABaseline.ps1')

    await page.getByRole('tab', { name: 'Devices' }).click()
    await expect(page.getByRole('row', { name: /SYD-EXEC-LT04.*Not compliant/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Devices without a compliance policy.*Marked non-compliant/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Personal \(BYOD\) device enrolment.*Blocked across Windows/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Legacy Android Device Administrator.*Blocked/ })).toBeVisible()
    await expect(page.getByRole('heading', { name: 'Defender XDR active incidents' })).toBeVisible()
    const [comparison] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download CSV' }).click()])
    expect(comparison.suggestedFilename()).toBe('numbat-defender-comparison.csv')

    await page.getByRole('tab', { name: 'Email' }).click()
    await expect(page.getByRole('row', { name: /^southerncross\.gov\.au.*Only reports/ })).toBeVisible()

    await page.getByRole('tab', { name: 'SharePoint' }).click()
    await expect(page.getByRole('heading', { name: 'SharePoint and OneDrive sharing' })).toBeVisible()
    await expect(page.getByText(/Anyone links enabled/)).toBeVisible()
    await expect(page.getByRole('row', { name: /Idle session sign-out.*Enabled \(1 hour\)/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Guest invitation account match.*Required/ })).toBeVisible()
    await expect(page.getByRole('row', { name: /Unmanaged device sync.*Restricted to domain-joined devices/ })).toBeVisible()

    await page.getByRole('tab', { name: 'Hunting queries' }).click()
    await page.getByText('Apps with powerful secrets, and where they sign in from', { exact: true }).click()
    await expect(page.getByText(/AADServicePrincipalSignInLogs/).first()).toBeVisible()
    const [queries] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download all 44' }).click()])
    expect(queries.suggestedFilename()).toBe('numbat-hunting-queries.kql')

    await page.getByRole('button', { name: 'Read Microsoft 365 again' }).click()
    await expect(page.getByRole('button', { name: 'Read Microsoft 365 again' })).toBeEnabled()
    await page.getByRole('button', { name: 'See attack paths' }).click()
    await expect(page.getByLabel('Search paths')).toHaveValue('Microsoft 365')
  })

  test('measures compliance, takes an attestation, and starts the matching fix', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Compliance')
    await expect(page.getByRole('heading', { name: 'Essential Eight: Maturity Level 0' })).toBeVisible()

    // The sample restore test is out of date, so backups cannot be confirmed until someone renews it.
    const backups = page.locator('tr', { has: page.getByRole('button', { name: 'Regular Backups' }) })
    await expect(backups.getByText('No evidence for Level 1')).toBeVisible()
    await page.getByRole('button', { name: 'Regular Backups' }).click()
    await page.getByLabel('Attest to ISM-1515').check()
    await page.getByLabel('How you know').fill('Restored the records system on 20 December, witnessed by operations')
    await page.getByRole('button', { name: 'Save attestation' }).click()
    await expect(backups.getByText('Level 2 met')).toBeVisible()

    // ASD Essentials: what is true gives the rating, and the domain counts it
    await page.getByRole('tab', { name: 'ASD Essentials' }).click()
    await expect(page.locator('tr', { has: page.getByRole('button', { name: 'User devices' }) })).toContainText('Not started')
    await page.getByRole('button', { name: 'User devices' }).click()
    await expect(page.getByRole('heading', { name: 'User devices: not started' })).toBeVisible()
    await page.locator('summary').filter({ hasText: 'Trustworthy software' }).click()
    await page.getByRole('button', { name: 'Rate this action: IT.PRO-07.1' }).click()
    await page.getByLabel(/^Unsupported, unverified or unauthorised software can execute/).check()
    await expect(page.getByRole('combobox', { name: 'Rating' })).toHaveValue('not_effective')
    await page.getByLabel('How you know').fill('Unsigned tools still ran on 3 of 12 laptops on 20 December')
    await page.getByRole('button', { name: 'Save rating' }).click()
    await expect(page.getByRole('heading', { name: 'User devices: 0% effective' })).toBeVisible()
    // It is judged by the endpoints in the domain, and people can say which ones those are
    await expect(page.getByRole('list', { name: 'Found on the endpoints in this domain' }).first()).toContainText('enforce application control')
    await page.getByRole('button', { name: 'BNE-DEV-LT12' }).click()
    await expect(page.getByRole('heading', { name: 'BNE-DEV-LT12' })).toBeVisible()
    await expect(page.getByLabel('User devices')).toBeChecked()
    await page.getByLabel('Privileged environments').click()
    await expect(page.getByLabel('Privileged environments')).toBeChecked()
    await openPage(page, 'Compliance')
    await page.getByRole('tab', { name: 'ASD Essentials' }).click()
    await expect(page.locator('tr', { has: page.getByRole('button', { name: 'User devices' }) })).toContainText('0%')
    await page.getByRole('button', { name: 'Privileged environments' }).click()
    await expect(page.getByRole('button', { name: 'BNE-DEV-LT12' })).toBeVisible()

    // Other frameworks can be filtered, and downloaded as they are shown
    await page.getByRole('tab', { name: 'Other frameworks' }).click()
    await page.getByRole('button', { name: /Australian ISM/i }).click()
    await expect(page.getByText(/ISM-1690/).first()).toBeVisible()
    await page.getByLabel('Show controls that are').selectOption('fail')
    await page.getByLabel('Search controls').fill('ISM')
    const [csv] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download CSV' }).last().click()])
    expect(csv.suggestedFilename()).toMatch(/\.csv$/)

    await page.getByRole('tab', { name: 'Essential Eight' }).click()
    await page.getByRole('button', { name: 'Block Office macros' }).first().click()
    await expect(page.getByLabel('Setting', { exact: true })).toHaveValue('restrict_office_macros')
    await expect(page.getByRole('region', { name: 'What this would change' })).toContainText('This would change')
  })

  test('makes reports and evidence, and can tell if a copy was changed', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Reports')
    await page.getByRole('button', { name: 'Preview' }).click()
    await expect(page.locator('iframe[title="Report preview"]')).toBeVisible()
    const [pack] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download evidence pack' }).click()])
    expect(pack.suggestedFilename()).toBe('numbat-evidence-pack.zip')

    // The checksum of each download is shown, and is in the audit log
    await pickDownload(page, 'Spreadsheet (CSV)')
    await expect(page.getByText(/Saved numbat-report\.csv.*audit log/)).toBeVisible()
    const report = await pickDownload(page, 'All the data (JSON)')
    await page.getByLabel('Choose a file').setInputFiles(await report.path())
    await expect(page.getByText(/is exactly as Numbat made it for claire\.henderson/)).toBeVisible()
    await page.getByLabel('Choose a file').setInputFiles({ name: 'altered.csv', mimeType: 'text/csv', buffer: Buffer.from('changed') })
    await expect(page.getByText(/Numbat did not make altered\.csv, or it has been changed since/)).toBeVisible()

    // A PDF comes from the print window, with the whole report in it
    await page.evaluate(() => {
      new MutationObserver((found) => {
        for (const f of found.flatMap((m) => [...m.addedNodes]))
          if (f instanceof HTMLIFrameElement)
            f.addEventListener('load', () => {
              f.contentWindow!.print = () => document.body.setAttribute('data-printed', f.contentDocument!.querySelector('h1')!.textContent!)
            }, { capture: true })
      }).observe(document.body, { childList: true })
    })
    await page.getByRole('button', { name: 'Download', exact: true }).click()
    await page.getByRole('button', { name: 'PDF, from the print window' }).click()
    await expect(page.locator('body')).toHaveAttribute('data-printed', 'Cyber security report')
  })

  test('makes installers for each system, and revokes what should not join', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Deploy agents')
    // The server works the checksums out first, which can take a while on a busy computer.
    await expect(page.getByText(/Use a checksum to allow the agent in App Control/)).toBeVisible({ timeout: 20_000 })
    await expect(page.getByText('--print-telemetry')).toBeVisible()
    await expect(page.getByRole('link', { name: 'Windows (Intel or AMD)' })).toHaveAttribute('href', '/downloads/numbat-agent-windows-amd64.exe')
    await expect(page.getByRole('link', { name: 'Linux (Intel or AMD)' })).toBeVisible()

    await page.getByLabel('Name for this group').fill('Lost laptop project')
    await page.getByRole('button', { name: 'Create install scripts' }).click()
    const [pkg] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download the package' }).click()])
    expect(pkg.suggestedFilename()).toBe('numbat-agent.zip')
    await expect(page.getByRole('button', { name: 'Copy: Install command' })).toBeVisible()
    await page.getByRole('tab', { name: 'macOS' }).click()
    await page.getByText('install-macos.sh', { exact: true }).click()
    await expect(page.getByText(/Verify the agent before it goes anywhere/)).toBeVisible()
    await page.getByRole('button', { name: 'Revoke Lost laptop project' }).click()
    await expect(page.getByText('Revoked', { exact: true }).first()).toBeVisible()

    // Pairs of scripts for endpoints where Auto-Heal is off
    const smb = page.getByTestId('remediation').first()
    await smb.locator('summary').first().click()
    await smb.getByText('detect-smbv1-disabled.ps1').click()
    await expect(smb.getByText(/Get-SmbServerConfiguration/i).first()).toBeVisible()
    await smb.getByText('remediate-smbv1-disabled.ps1').click()
    await expect(page.getByText(/#Requires -RunAsAdministrator/i).first()).toBeVisible()
    const asr = page.getByTestId('remediation').filter({ hasText: 'Turn on attack surface reduction rules' })
    await asr.locator('summary').first().click()
    await expect(asr.getByText('detect-defender-asr.ps1')).toBeVisible()
    await expect(asr.getByText('remediate-defender-asr.ps1')).toBeVisible()
  })

  test('checks itself, replaces its signing key, and says what changed in its settings', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Settings')
    const [copy] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download a copy' }).click()])
    await page.getByLabel('Compare with an earlier copy').setInputFiles(await copy.path())
    await expect(page.getByText(/Nothing has changed since the copy claire\.henderson/)).toBeVisible()

    await page.getByRole('button', { name: 'Replace the key' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Replace the key' }).click()
    await expect(page.getByText(/The key was replaced/)).toBeVisible()

    await page.getByRole('tab', { name: 'Health' }).click()
    await expect(page.getByRole('heading', { name: /things? to look at/ })).toBeVisible()
    await expect(page.getByText(/entries are intact, but not sealed/)).toBeVisible()
    await page.getByRole('button', { name: 'Check again' }).click()
  })

  test('sends the alerts people choose, and shows what another system receives', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Settings')
    await page.getByRole('tab', { name: 'Alerts' }).click()
    await expect(page.getByText('SecOps Microsoft Teams Channel', { exact: true })).toBeVisible()
    await page.getByRole('button', { name: 'Send a test to SecOps Microsoft Teams Channel' }).click()
    await expect(page.getByText('Test alert', { exact: true }).first()).toBeVisible()
    await expect(page.getByText(/The sample estate does not contact other systems/).first()).toBeVisible()

    await page.getByRole('button', { name: 'Add channel' }).click()
    await page.getByLabel('Only some').check()
    await expect(page.getByLabel('The audit log was altered')).toBeVisible()

    await page.getByText('Connect your own system').click()
    await expect(page.getByText('X-Numbat-Signature-256').first()).toBeVisible()
    await expect(page.getByText(/application\/vnd\.microsoft\.card\.adaptive/i)).toBeVisible()
    await page.getByLabel('Alert shown in the example').selectOption('sla.48h_breach')
    await expect(page.getByText(/1 urgent fix past the 48-hour deadline/i)).toBeVisible()
    await page.getByLabel('Format of the example').selectOption('webhook')
    await expect(page.getByText(/"source": "numbat"/i)).toBeVisible()
  })

  test('checks Azure, Azure DevOps, Jira and Confluence settings and filters by area', async ({ page }) => {
    await page.goto('/')
    await page.getByRole('button', { name: /Claire Henderson/i }).click()
    await openPage(page, 'Cloud settings')
    await expect(page.getByRole('heading', { name: /^Azure:/ })).toBeVisible()
    await expect(page.getByRole('heading', { name: /^Azure DevOps:/ })).toBeVisible()
    await expect(page.getByRole('heading', { name: /^Jira and Confluence:/ })).toBeVisible()

    const remoteFinding = page.getByTestId('cloud-finding').filter({ hasText: 'A network security group lets the internet reach remote access' })
    await remoteFinding.locator('summary').click()
    await expect(remoteFinding.getByText('nsg-dev-vm')).toBeVisible()

    const azureArea = page.locator('#area-filter-azure')
    await azureArea.selectOption('Storage')
    await expect(page.getByText('Showing checks in Storage.')).toBeVisible()
    await expect(page.getByText('Storage accounts allow anonymous access')).toBeVisible()
    await expect(page.getByText('A network security group lets the internet reach remote access')).toBeHidden()
    await azureArea.selectOption('')
    await expect(page.getByText('A network security group lets the internet reach remote access')).toBeVisible()

    const azureSeverity = page.locator('#severity-filter-azure')
    await azureSeverity.selectOption('high')
    await expect(page.getByText('A network security group lets the internet reach remote access')).toBeVisible()
    await expect(page.getByText('Storage accounts allow older TLS versions')).toBeHidden()

    const azureSearch = page.locator('#search-filter-azure')
    await azureSearch.fill('nsg-dev-vm')
    await expect(page.getByText('A network security group lets the internet reach remote access')).toBeVisible()
    await expect(page.getByText('Storage accounts allow anonymous access')).toBeHidden()

    await page.getByRole('button', { name: 'Clear filters' }).click()
    await expect(azureSeverity).toHaveValue('')
    await expect(azureSearch).toHaveValue('')
    await expect(page.getByText('Storage accounts allow anonymous access')).toBeVisible()

    await page.getByRole('button', { name: 'See attack paths' }).click()
    await expect(page.getByLabel('Search paths')).toHaveValue('cloud')
  })
})
