import { expect, test } from '@playwright/test';
import { mockApi, respond } from './fixtures';

test('redirects unauthenticated visitors to login with a return path', async ({ page }) => {
  await mockApi(page, async (route) => respond(route, { error: { code: 'UNAUTHORIZED', message: 'Sign in required' } }, 401));
  await page.goto('/dashboard');
  await expect(page).toHaveURL(/\/login\?next=%2Fdashboard$/);
  await expect(page.getByRole('heading', { name: 'Welcome back' })).toBeVisible();
});
