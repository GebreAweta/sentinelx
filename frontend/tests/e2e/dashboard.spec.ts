import { expect, test } from '@playwright/test';
import { authenticate, fixtureOverview, fixtureTrends, mockApi, respond } from './fixtures';

test('loads real dashboard metrics from the API', async ({ page }) => {
  await authenticate(page);
  await mockApi(page, async (route, path) => {
    if (path === '/dashboard/overview') return respond(route, { data: fixtureOverview });
    if (path === '/dashboard/trends') return respond(route, { data: fixtureTrends });
    if (path === '/auth/me') return respond(route, { id: 'u1', email: 'analyst@example.com' });
    if (path === '/organizations') return respond(route, []);
    await respond(route, { items: [] });
  });

  await page.goto('/dashboard');
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByText('Verified assets')).toBeVisible();
  await expect(page.getByText('3', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('12', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('5', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('1 critical')).toBeVisible();
});
