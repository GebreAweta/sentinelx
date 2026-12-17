import { expect, test } from '@playwright/test';
import { authenticate, fixtureAsset, mockApi, respond } from './fixtures';

test('registers an asset through the API', async ({ page }) => {
  let submitted: unknown = null;
  await authenticate(page);
  await mockApi(page, async (route, path) => {
    if (path === '/auth/me') return respond(route, { id: 'u1', email: 'analyst@example.com' });
    if (path === '/organizations') return respond(route, []);
    if (path === '/assets' && route.request().method() === 'POST') {
      submitted = route.request().postDataJSON();
      return respond(route, fixtureAsset, 201);
    }
    if (path === '/assets') return respond(route, { items: [fixtureAsset], meta: { page: 1, page_size: 20, total: 1, has_next: false } });
    await respond(route, { items: [], meta: { page: 1, page_size: 20, total: 0, has_next: false } });
  });

  await page.goto('/assets');
  await page.getByRole('button', { name: 'Register asset' }).click();
  await page.getByLabel('Target value').fill('example.com');
  await page.getByLabel('Labels').fill('production, external');
  await page.getByRole('button', { name: 'Register', exact: true }).click();

  await expect(page.getByText('Asset registered. Verify ownership before scanning.')).toBeVisible();
  expect(submitted).toMatchObject({ type: 'domain', value: 'example.com', labels: { production: '', external: '' } });
});
