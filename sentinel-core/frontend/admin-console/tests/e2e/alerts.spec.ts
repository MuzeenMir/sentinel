import { test, expect } from '@playwright/test'
import { mockAlertRoutes, mockAuthRoutes, mockFallback, seedAuthState } from './helpers'

test.describe('Alerts — triage workflow', () => {
  test.beforeEach(async ({ page }) => {
    await mockFallback(page)
    await mockAuthRoutes(page)
    await mockAlertRoutes(page)
    await seedAuthState(page)
    await page.goto('/alerts')
    await expect(page.getByRole('heading', { name: 'Alerts' })).toBeVisible()
  })

  const rows = 'ul[aria-label="Alerts"] > li'

  test('lists what ran, how severe it is and the chain it belongs to', async ({ page }) => {
    await expect(page.locator(rows)).toHaveCount(3)
    const first = page.locator(rows).first()
    await expect(first.locator('.badge-critical')).toBeVisible()
    await expect(first.getByText('web-01')).toBeVisible()
    await expect(first.getByRole('link', { name: /Discovery to exfiltration/ })).toHaveAttribute(
      'href',
      '/chains/c-1',
    )
  })

  test('filters by severity and by status', async ({ page }) => {
    await page.getByLabel('Severity').selectOption('critical')
    await expect(page.locator(rows)).toHaveCount(1)
    await expect(page.getByText("offensive tool 'nc'")).toBeVisible()

    await page.getByLabel('Status').selectOption('acknowledged')
    await expect(page.getByText('No alerts match these filters.')).toBeVisible()

    await page.getByLabel('Severity').selectOption('')
    await expect(page.getByText('account created')).toBeVisible()
  })

  test('an alert can be acknowledged and then resolved', async ({ page }) => {
    const first = page.locator(rows).first()
    await first.getByRole('button', { name: 'Acknowledge' }).click()
    await expect(first.getByText('Acknowledged by demo')).toBeVisible()

    await first.getByRole('button', { name: 'Resolve' }).click()
    await expect(first.getByText('Resolved by demo')).toBeVisible()
    await expect(first.getByRole('button')).toHaveCount(0)
  })
})
