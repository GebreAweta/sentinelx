import type { Page, Route } from '@playwright/test';

export const fixtureUser = {
  id: '00000000-0000-4000-8000-000000000001',
  email: 'analyst@example.com',
  full_name: 'Fixture Analyst',
  role: 'MEMBER',
  mfa_enabled: false,
};

export const fixtureAdminUser = {
  id: '00000000-0000-4000-8000-000000000002',
  email: 'admin@example.com',
  full_name: 'Fixture Admin',
  role: 'PLATFORM_ADMIN',
  is_platform_admin: true,
  mfa_enabled: false,
};

export const fixtureOrgAdminUser = {
  id: '00000000-0000-4000-8000-000000000003',
  email: 'org-admin@example.com',
  full_name: 'Fixture Org Admin',
  role: 'ADMIN',
  is_platform_admin: false,
  mfa_enabled: false,
};

export const fixtureAsset = {
  id: '10000000-0000-4000-8000-000000000001',
  organization_id: '00000000-0000-4000-8000-000000000009',
  type: 'domain',
  value: 'example.com',
  display_value: 'example.com',
  labels: { production: '' },
  verification_status: 'verified',
  created_at: '2026-01-01T00:00:00Z',
};

/** Mirrors backend `DashboardOverviewOut`; no security_score or recent findings exist. */
export const fixtureOverview = {
  assets_total: 4,
  assets_verified: 3,
  scans_total: 12,
  scans_running: 1,
  scans_completed_30d: 11,
  vulnerabilities_open: 5,
  severity_counts: [
    { severity: 'CRITICAL', count: 1 },
    { severity: 'HIGH', count: 2 },
    { severity: 'MEDIUM', count: 2 },
  ],
  reports_total: 3,
  generated_at: '2026-01-01T00:00:00Z',
};

export const fixtureTrends = {
  days: 30,
  items: [
    { day: '2026-01-01', scans: 2, new_vulnerabilities: 3, resolved_vulnerabilities: 1 },
    { day: '2026-01-02', scans: 4, new_vulnerabilities: 6, resolved_vulnerabilities: 2 },
  ],
};

export async function authenticate(page: Page): Promise<void> {
  await page.context().addCookies([
    { name: 'sid', value: 'fixture-access-token', url: 'http://127.0.0.1:3100', httpOnly: true, sameSite: 'Lax' },
    { name: 'csrf', value: 'fixture-csrf-token', url: 'http://127.0.0.1:3100', sameSite: 'Lax' },
  ]);
}

export async function mockApi(
  page: Page,
  handler: (route: Route, path: string, search: URLSearchParams) => Promise<void> | void,
): Promise<void> {
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());
    await handler(route, url.pathname.replace(/^\/api\/v1/, ''), url.searchParams);
  });
}

export async function respond(route: Route, body: unknown, status = 200, headers: Record<string, string> = {}): Promise<void> {
  await route.fulfill({
    status,
    contentType: 'application/json',
    headers,
    body: JSON.stringify(body),
  });
}
