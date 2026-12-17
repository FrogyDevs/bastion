// WP-23 smoke tests: settings changes (and their audit entries), feedback, servers, language.
import { expect, test, type Page } from '@playwright/test'

import { MockApi } from './mock-api'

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

async function openSettings(page: Page): Promise<void> {
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Settings' }).click()
  await expect(page.getByRole('heading', { name: 'Settings', level: 1 })).toBeVisible()
}

test('a rule and retention change are saved and appear in the audit log', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openSettings(page)

  const r01 = page.getByRole('form', { name: /R01/ })
  await r01.getByRole('checkbox').uncheck()
  await r01.getByRole('button', { name: 'Save' }).click()
  await expect(r01.getByText('Saved')).toBeVisible()
  expect(api.writes.at(-1)).toEqual({ path: '/settings/rules/R01', body: { override: { enabled: false } } })

  await r01.getByRole('checkbox').check()
  await r01.getByRole('button', { name: 'Thresholds' }).click()
  await r01.getByLabel('Attempts').fill('40')
  await r01.getByRole('button', { name: 'Save' }).click()
  await expect(r01.getByText('Customised')).toBeVisible()
  expect(api.writes.at(-1)?.body).toEqual({ override: { attempts: 40 } })

  const retention = page.getByRole('region', { name: 'Retention' })
  await retention.getByLabel(/Keep log events/).fill('30')
  await retention.getByRole('button', { name: 'Save' }).click()
  await expect(retention.getByText('Saved')).toBeVisible()
  expect(api.writes.at(-1)).toEqual({ path: '/settings/retention', body: { days: 30 } })

  await page.getByRole('link', { name: 'Audit log' }).click()
  await page.getByLabel('Event').selectOption({ label: 'Settings changes' })
  const table = page.getByRole('table', { name: 'Audit entries' })
  await expect(table.getByRole('row')).toHaveCount(4) // header + 3 changes
  await expect(table).toContainText('retention_days')
  await expect(table).toContainText('rules.R01')
  await page.getByRole('button', { name: 'Verify chain' }).click()
  await expect(page.getByText(/Chain intact/)).toBeVisible()
})

test('an out-of-range value is not sent', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await openSettings(page)
  const retention = page.getByRole('region', { name: 'Retention' })
  await retention.getByLabel(/Keep log events/).fill('0')
  await retention.getByRole('button', { name: 'Save' }).click()
  await expect(retention.getByText('Saved')).toHaveCount(0)
  expect(await retention.getByLabel(/Keep log events/).evaluate((el: HTMLInputElement) => el.validity.valid)).toBe(false)
  expect(api.writes).toEqual([])
  expect(api.retentionDays).toBe(90)
})

test('switching dry run off needs a typed confirmation', async ({ page }) => {
  const api = new MockApi()
  api.response = { ...api.response, dry_run: true }
  await login(page, api)
  await openSettings(page)
  const response = page.getByRole('region', { name: 'Response' })
  await response.getByLabel(/Dry run/).uncheck()
  await response.getByRole('button', { name: 'Save' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('button', { name: 'Switch on' })).toBeDisabled()
  await dialog.getByLabel(/Type/).fill('change servers')
  await dialog.getByRole('button', { name: 'Switch on' }).click()
  await expect(response.getByText('Saved')).toBeVisible()
  expect(api.writes.at(-1)?.body).toMatchObject({ enabled: true, dry_run: false })
  await expect(response.getByText(/^sudo sh install-response\.sh --public-key/)).toBeVisible()
})

test('mark an incident as a false positive with a comment', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await page.getByRole('link', { name: /Account takeover: deploy/ }).click()
  const panel = page.getByRole('region', { name: 'Your verdict' })
  await panel.getByLabel('False positive').check()
  await expect(panel.getByLabel('Right severity')).toHaveCount(0)
  await panel.getByLabel(/Comment/).fill('admin testing from home')
  await panel.getByRole('button', { name: 'Save verdict' }).click()
  await expect(panel.getByText('Saved')).toBeVisible()
  await expect(panel.getByTestId('feedback-current')).toContainText('False positive')
  expect(api.writes.at(-1)).toEqual({
    path: '/incidents/11111111-1111-4111-8111-111111111111/feedback',
    body: { verdict: 'false_positive', note: 'admin testing from home' },
  })
})

test('a true positive carries the right severity and response', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await page.getByRole('link', { name: /Account takeover: deploy/ }).click()
  const panel = page.getByRole('region', { name: 'Your verdict' })
  await panel.getByLabel('True positive').check()
  await panel.getByLabel('Right severity').selectOption('high')
  await panel.getByLabel('Right response').selectOption('block_ip')
  await panel.getByRole('button', { name: 'Save verdict' }).click()
  await expect(panel.getByText('Saved')).toBeVisible()
  expect(api.writes.at(-1)?.body).toEqual({ verdict: 'true_positive', note: '', severity: 'high', playbook: 'block_ip' })
})

test('viewers see settings read-only, no audit log and no verdict form', async ({ page }) => {
  const api = new MockApi()
  api.role = 'viewer'
  await login(page, api)
  await expect(page.getByRole('link', { name: 'Audit log' })).toHaveCount(0)
  await openSettings(page)
  await expect(page.getByText('You have read access')).toBeVisible()
  await expect(page.getByRole('form', { name: /R01/ }).getByRole('checkbox')).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Save' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Incidents' }).click()
  await page.getByRole('link', { name: /Account takeover: deploy/ }).click()
  await expect(page.getByRole('button', { name: 'Save verdict' })).toHaveCount(0)
  expect(api.writes).toEqual([])
})

test('add a server, get its install command, test and revoke', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await page.getByRole('link', { name: 'Servers' }).click()
  await page.getByLabel('New server name').fill('db1')
  await page.getByRole('button', { name: 'Add server' }).click()
  await expect(page.getByRole('region', { name: /Install command for db1/ })).toBeVisible()
  await expect(page.getByLabel('Install command', { exact: true })).toContainText('tok-db1')
  await expect(page.getByRole('button', { name: 'Download script' })).toBeVisible()

  const web = page.getByRole('row', { name: /web1/ })
  await web.getByRole('button', { name: 'Test' }).click()
  const results = page.getByRole('list', { name: 'Test results' })
  await expect(results).toContainText('Enrolled with a client certificate.')
  await expect(results).toContainText('No heartbeat')

  await web.getByRole('button', { name: 'Revoke' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel(/Note/).fill('decommissioned')
  await expect(dialog.getByRole('button', { name: 'Revoke' })).toBeDisabled()
  await dialog.getByLabel(/Type/).fill('web1')
  await dialog.getByRole('button', { name: 'Revoke' }).click()
  await expect(web.getByText('Revoked')).toBeVisible()
  expect(api.writes.map((w) => w.path)).toEqual(['/servers', '/servers/s-db1/enroll', `/servers/${String(api.servers[0].id)}/revoke`])
})

test('the language switch changes the navigation', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  await page.getByLabel('Language').selectOption('de')
  const nav = page.getByRole('navigation', { name: 'Main' })
  await expect(nav.getByRole('link', { name: 'Einstellungen' })).toBeVisible()
  await expect(page.locator('html')).toHaveAttribute('lang', 'de')
  await page.getByLabel('Sprache').selectOption('en')
  await expect(nav.getByRole('link', { name: 'Settings' })).toBeVisible()
})

test('settings and audit pages fit the viewport', async ({ page }) => {
  const api = new MockApi()
  await login(page, api)
  for (const name of ['Settings', 'Servers', 'Audit log']) {
    await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name }).click()
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
    expect(overflow, name).toBeLessThanOrEqual(0)
  }
})
