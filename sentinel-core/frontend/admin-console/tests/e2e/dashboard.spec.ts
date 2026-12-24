import { test, expect } from '@playwright/test'
import { mockDashboardRoutes, mockFallback, seedAuthState, gotoDashboard } from './helpers'

test('overview reports whether the host is watched and what was found', async ({ page }) => {
  await mockFallback(page)
  await mockDashboardRoutes(page)
  await seedAuthState(page)
  await gotoDashboard(page)

  await expect(page.getByText('Watching this host.')).toBeVisible()
  await expect(page.getByRole('link', { name: /Attack chains, last 24 hours/ })).toContainText('2')
  await expect(page.getByText('Alerts, last 24 hours')).toBeVisible()
})
