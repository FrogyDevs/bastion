import { expect, test, type Page } from '@playwright/test'

import { CSRF, INCIDENT_ID, MockApi, SESSION } from './mock-api'

async function login(page: Page, api: MockApi): Promise<void> {
  await api.install(page)
  await page.goto('/')
  await page.getByLabel('Organisation').fill('lab')
  await page.getByLabel('E-mail').fill('admin@lab.example')
  await page.getByLabel('Password').fill('correct horse battery')
  await page.getByLabel('Authenticator code').fill('123456')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible()
}

async function openIncident(page: Page): Promise<void> {
  await page.getByRole('link', { name: /Account takeover: deploy/ }).click()
  await expect(page.getByRole('heading', { name: 'Account takeover: deploy' })).toBeVisible()
}

function card(page: Page, name: RegExp) {
  return page.getByRole('article', { name })
}

test('login rejects a wrong code, then succeeds', async ({ page }) => {
  const api = new MockApi()
  await api.install(page)
  await page.goto('/')
  await page.getByLabel('Organisation').fill('lab')
  await page.getByLabel('E-mail').fill('admin@lab.example')
  await page.getByLabel('Password').fill('correct horse battery')
  await page.getByLabel('Authenticator code').fill('000000')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('alert')).toContainText('login failed')
  await expect(page.getByLabel('Password')).toHaveValue('')
  await page.getByLabel('Password').fill('correct horse battery')
  await page.getByLabel('Authenticator code').fill('123456')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByText('admin@lab.example · admin')).toBeVisible()
})

test('list filters and opens an incident with timeline and enrichment', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await page.getByRole('checkbox', { name: 'Low' }).click()
  await expect(page.getByRole('checkbox', { name: 'Low' })).toBeChecked()
  await expect(page.getByText('No incidents match these filters')).toBeVisible()
  await expect(page).toHaveURL(/severity=low/)
  await page.getByRole('checkbox', { name: 'Critical' }).click()
  await expect(page).toHaveURL(/severity=low&severity=critical/)
  await openIncident(page)
  await expect(page.getByText('Login after failures')).toBeVisible()
  // Log content is text, never markup.
  await expect(page.getByText('<script>alert(1)</script>', { exact: false })).toBeVisible()
  await expect(page.getByText('<b>not bold</b>', { exact: false })).toBeVisible()
  await expect(page.getByRole('table', { name: 'Addresses' })).toContainText('64500')
})

test('approve and run a low-risk action, then undo it', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openIncident(page)
  const block = card(page, /Block an address/)
  await block.getByRole('button', { name: 'Approve and run' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('This changes the server now.')
  await dialog.getByRole('button', { name: 'Approve and run' }).click()
  await expect(block.locator('header').getByText('Done', { exact: true })).toBeVisible()
  await expect(block.getByText('Run:')).toBeVisible()

  await block.getByRole('button', { name: 'Undo' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Undo' }).click()
  await expect(block.locator('header').getByText('Undone', { exact: true })).toBeVisible()
  expect(api.writes.map((w) => w.path)).toEqual(['/proposals/p-block/approve', '/proposals/p-block/undo'])
  expect(api.writes[0].body).toMatchObject({ execute: true, confirm: false })
  expect(api.writes[1].body).toMatchObject({ confirm: true })
})

test('a risky irreversible action needs the target typed', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openIncident(page)
  const kill = card(page, /End all sessions/)
  await expect(kill.getByText('Irreversible')).toBeVisible()
  await kill.getByRole('button', { name: 'Approve', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('cannot be undone')
  const confirm = dialog.getByRole('button', { name: 'Approve' })
  await expect(confirm).toBeDisabled()
  await dialog.getByLabel(/Type/).fill('root')
  await expect(confirm).toBeDisabled()
  await dialog.getByLabel(/Type/).fill('deploy')
  await confirm.click()
  await expect(kill.locator('header').getByText('Approved', { exact: true })).toBeVisible()
  await expect(kill.getByRole('button', { name: 'Run now' })).toBeVisible()
  expect(api.writes[0].body).toMatchObject({ confirm: true })
})

test('reject with a note', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openIncident(page)
  const lock = card(page, /Lock an account/)
  await lock.getByRole('button', { name: 'Reject' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel(/Note/).fill('known maintenance window')
  await dialog.getByRole('button', { name: 'Reject' }).click()
  await expect(lock.locator('header').getByText('Rejected', { exact: true })).toBeVisible()
  await expect(lock.getByText('Note: known maintenance window')).toBeVisible()
  await expect(lock.getByRole('button')).toHaveCount(0)
})

test('viewers see actions but no decision buttons', async ({ page }) => {
  const api = new MockApi()
  api.role = 'viewer'
  await login(page, api)
  await openIncident(page)
  await expect(page.getByText('You have read access')).toBeVisible()
  await expect(card(page, /Block an address/).getByRole('button')).toHaveCount(0)
})

test('no secrets or raw tokens in the page, storage or URL', async ({ page, context }) => {
  const api = new MockApi()
  await login(page, api)
  await openIncident(page)
  const html = await page.content()
  for (const secret of [CSRF, SESSION, 'correct horse battery']) {
    expect(html).not.toContain(secret)
    expect(page.url()).not.toContain(secret)
  }
  const storage = await page.evaluate(() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]))
  expect(storage).not.toContain(CSRF)
  // The session cookie is HttpOnly: scripts cannot read it.
  expect(await page.evaluate(() => document.cookie)).not.toContain(SESSION)
  expect((await context.cookies()).find((c) => c.name === 'bastion_session')?.httpOnly).toBe(true)
})

test('session expiry returns to the login form', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  api.loggedIn = false
  await page.goto(`/incidents/${INCIDENT_ID}`)
  await expect(page.getByLabel('Authenticator code')).toBeVisible()
})

test('layout fits the viewport without horizontal scrolling', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openIncident(page)
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
  expect(overflow).toBeLessThanOrEqual(0)
  await expect(card(page, /Block an address/).getByRole('button', { name: 'Approve and run' })).toBeInViewport({ ratio: 0.5 })
})
