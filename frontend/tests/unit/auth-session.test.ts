import { describe, expect, it } from 'vitest';
import { unwrapDataEnvelope } from '@/lib/api/client';
import type { User } from '@/lib/api/schemas';
import { isAdminUser } from '@/lib/auth/client';
import { landingPathFor, safeNextPath, unwrapIdentityPayload } from '@/lib/auth/session';

const member = { id: 'u-1', role: 'MEMBER' } as User;
const orgAdmin = { id: 'u-2', role: 'ADMIN', is_platform_admin: false } as User;
const admin = { id: 'u-3', role: 'PLATFORM_ADMIN', is_platform_admin: true } as User;

describe('backend response envelopes', () => {
  it('unwraps API data envelopes for typed clients', () => {
    expect(unwrapDataEnvelope({ data: { items: [] } })).toEqual({ items: [] });
    expect(unwrapDataEnvelope({ items: [] })).toEqual({ items: [] });
  });

  it('unwraps identity payloads from either envelope shape', () => {
    const user = { id: 'u-4', email: 'admin@example.com', is_platform_admin: true };
    expect(unwrapIdentityPayload({ data: user })).toEqual(user);
    expect(unwrapIdentityPayload({ user })).toEqual(user);
    expect(unwrapIdentityPayload(user)).toEqual(user);
  });
});

describe('post-authentication routing', () => {
  it('uses only the backend platform-admin flag', () => {
    expect(isAdminUser(admin)).toBe(true);
    expect(isAdminUser(orgAdmin)).toBe(false);
    expect(isAdminUser(member)).toBe(false);
    expect(landingPathFor(orgAdmin)).toBe('/dashboard');
  });

  it('lands platform admins on the admin overview', () => {
    expect(safeNextPath(null, admin)).toBe('/admin');
    expect(safeNextPath('/dashboard', admin)).toBe('/dashboard');
    expect(safeNextPath('/admin/audit-logs', admin)).toBe('/admin/audit-logs');
  });

  it('lands regular users on the dashboard', () => {
    expect(safeNextPath(null, member)).toBe('/dashboard');
    expect(safeNextPath('/assets', member)).toBe('/assets');
  });

  it('refuses to route non-platform-admins into admin pages', () => {
    expect(safeNextPath('/admin', member)).toBe('/dashboard');
    expect(safeNextPath('/admin/users', orgAdmin)).toBe('/dashboard');
  });

  it('rejects open redirects, encoded separators, and authentication loops', () => {
    expect(safeNextPath('//evil.example', admin)).toBe('/admin');
    expect(safeNextPath('/\\evil.example', member)).toBe('/dashboard');
    expect(safeNextPath('https://evil.example', admin)).toBe('/admin');
    expect(safeNextPath('/login?next=/admin', admin)).toBe('/admin');
    expect(safeNextPath('/register', member)).toBe('/dashboard');
    expect(safeNextPath('/forgot-password', member)).toBe('/dashboard');
  });
});
