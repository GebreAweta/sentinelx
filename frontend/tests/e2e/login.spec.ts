import { expect, test } from '@playwright/test';
import {
  fixtureAdminUser,
  fixtureOrgAdminUser,
  fixtureUser,
  mockApi,
  respond,
} from './fixtures';

const emptyPage = { items: [], meta: { page: 1, page_size: 20, total: 0, has_next: false } };

function mockLogin(identity: unknown, cookie: string) {
  return async (route: import('@playwright/test').Route, path: string) => {
    if (path === '/auth/login') {
      await respond(route, { message: 'ok' }, 200, {
        'set-cookie': `sid=${cookie}; Path=/; SameSite=Lax`,
      });
      return;
    }
    if (path === '/auth/me') {
      await respond(route, identity);
      return;
    }
    if (path === '/admin') {
      await respond(route, {
        data: {
          scope: 'platform',
          role: 'PLATFORM_ADMIN',
          capabilities: ['users', 'organizations', 'scans', 'audit-logs', 'system-health'],
        },
      });
      return;
    }
    await respond(route, emptyPage);
  };
}

test('signs in and redirects to the dashboard', async ({ page }) => {
  await mockApi(page, mockLogin(fixtureUser, 'fixture-access-token'));

  await page.goto('/login');
  await page.getByLabel('Work email').fill('analyst@example.com');
  await page.getByLabel('Password').fill('CorrectHorse9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
});

test('signs in a platform admin and redirects to the admin overview', async ({ page }) => {
  await mockApi(page, mockLogin({ data: fixtureAdminUser }, 'admin-access-token'));

  await page.goto('/login');
  await page.getByLabel('Work email').fill('admin@example.com');
  await page.getByLabel('Password').fill('CorrectHorse9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page).toHaveURL(/\/admin$/);
  await expect(page.getByRole('heading', { name: 'Administration', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Audit logs' })).toBeVisible();
});

test('does not route an organization admin into platform administration', async ({ page }) => {
  await mockApi(page, mockLogin(fixtureOrgAdminUser, 'org-admin-access-token'));

  await page.goto('/login?next=/admin');
  await page.getByLabel('Work email').fill('org-admin@example.com');
  await page.getByLabel('Password').fill('CorrectHorse9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole('link', { name: 'Audit logs' })).toHaveCount(0);
});

test('does not grant a regular member access to admin even with next=/admin', async ({ page }) => {
  await mockApi(page, mockLogin(fixtureUser, 'fixture-access-token'));

  await page.goto('/login?next=/admin');
  await page.getByLabel('Work email').fill('analyst@example.com');
  await page.getByLabel('Password').fill('CorrectHorse9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
});

test('rejects an external next parameter after sign-in', async ({ page }) => {
  await mockApi(page, mockLogin(fixtureUser, 'fixture-access-token'));

  await page.goto('/login?next=https://evil.example/steal');
  await page.getByLabel('Work email').fill('analyst@example.com');
  await page.getByLabel('Password').fill('CorrectHorse9');
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();

  await expect(page).toHaveURL(/\/dashboard$/);
});

test('server guard denies a regular member on a direct admin request', async ({ page }) => {
  await page.context().addCookies([
    { name: 'sid', value: 'fixture-access-token', url: 'http://127.0.0.1:3100', httpOnly: true, sameSite: 'Lax' },
  ]);
  await page.goto('/admin');
  await expect(page).toHaveURL(/\/dashboard\?error=forbidden$/);
});
