import { expect, test } from '@playwright/test';
import { authenticate, fixtureAsset, mockApi, respond } from './fixtures';

test('queues a scan with selected modules', async ({ page }) => {
  let submitted: unknown = null;
  await authenticate(page);
  await mockApi(page, async (route, path) => {
    if (path === '/auth/me') return respond(route, { id: 'u1', email: 'analyst@example.com' });
    if (path === '/organizations') return respond(route, []);
    if (path === '/assets') return respond(route, { items: [fixtureAsset], meta: { page: 1, page_size: 100, total: 1, has_next: false } });
    if (path === '/scans' && route.request().method() === 'POST') {
      submitted = route.request().postDataJSON();
      return respond(route, { scan: { id: '20000000-0000-4000-8000-000000000001' } }, 202);
    }
    if (path === '/scans') return respond(route, { items: [], meta: { page: 1, page_size: 20, total: 0, has_next: false } });
    await respond(route, { items: [] });
  });

  await page.goto('/scans');
  await page.getByRole('button', { name: 'Start scan' }).click();
  await page.getByRole('combobox', { name: 'Asset' }).click();
  await page.getByRole('option', { name: /example\.com/ }).click();
  await page.getByRole('button', { name: 'Queue scan' }).click();

  await expect(page.getByText('Scan queued')).toBeVisible();
  expect(submitted).toMatchObject({ asset_id: fixtureAsset.id, modules: ['dns', 'tls', 'http'] });
});
