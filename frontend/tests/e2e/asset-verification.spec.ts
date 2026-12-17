import { expect, test } from '@playwright/test';
import { authenticate, fixtureAsset, mockApi, respond } from './fixtures';

const assetId = fixtureAsset.id;
const challengeToken = 'sentinelx-verify-e2e-token';

test('shows the one-time challenge value after issuing a DNS verification', async ({ page }) => {
  let submitted: unknown = null;
  await authenticate(page);
  await mockApi(page, async (route, path) => {
    if (path === '/auth/me') return respond(route, { id: 'u1', email: 'analyst@example.com' });
    if (path === '/organizations') return respond(route, []);
    if (path === `/assets/${assetId}`) return respond(route, fixtureAsset);
    if (path === `/assets/${assetId}/verification`) {
      return respond(route, {
        data: { asset_id: assetId, status: 'pending', latest_verification: null, authorization_grant: null },
      });
    }
    if (path === `/assets/${assetId}/verifications`) return respond(route, []);
    if (path === `/assets/${assetId}/verify` && route.request().method() === 'POST') {
      submitted = route.request().postDataJSON();
      return respond(route, {
        id: '30000000-0000-4000-8000-000000000001',
        asset_id: assetId,
        method: 'dns_txt',
        status: 'pending',
        challenge_target: 'sentinelx-verify.example.com',
        challenge_token: challengeToken,
        expires_at: '2026-01-01T00:10:00Z',
        evidence: {},
        created_at: '2026-01-01T00:00:00Z',
      });
    }
    await respond(route, []);
  });

  await page.goto(`/assets/${assetId}`);
  await page.getByRole('tab', { name: 'Verification' }).click();
  await page.getByRole('button', { name: 'Run verification check' }).click();

  await expect(page.getByText('Publish this challenge value')).toBeVisible();
  await expect(page.getByText(challengeToken)).toBeVisible();
  await expect(page.getByText(/Create a TXT record at sentinelx-verify\.example\.com/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Copy challenge value' })).toBeVisible();
  expect(submitted).toEqual({ method: 'dns_txt' });
});
