import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { apiFetch } from '@/lib/api/client';
import { ApiError } from '@/lib/api/errors';
import { isAdminUser } from '@/lib/auth/client';

const schema = z.object({ ok: z.boolean() });

describe('browser API client', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it('validates successful responses with Zod', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 })),
    );
    await expect(apiFetch('/api/v1/test', { schema })).resolves.toEqual({ ok: true });
  });

  it('throws a typed error for the documented error envelope', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ error: { code: 'FORBIDDEN', message: 'Not allowed', request_id: 'r1' } }), { status: 403 }),
      ),
    );
    const error = await apiFetch('/api/v1/test', { schema }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).code).toBe('FORBIDDEN');
    expect((error as ApiError).requestId).toBe('r1');
  });

  it('refreshes once and replays the request after a 401', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Expired' } }), { status: 401 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(apiFetch('/api/v1/test', { schema })).resolves.toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

describe('client-side admin check', () => {
  it('trusts only the backend platform-admin flag', () => {
    expect(isAdminUser({ id: 'u1', is_platform_admin: true })).toBe(true);
    expect(isAdminUser({ id: 'u1', platform_admin: true })).toBe(true);
    expect(isAdminUser({ id: 'u1', role: 'PLATFORM_ADMIN' })).toBe(false);
    expect(isAdminUser({ id: 'u1', role: 'ADMIN', is_platform_admin: false })).toBe(false);
    expect(isAdminUser({ id: 'u1', role: 'MEMBER' })).toBe(false);
    expect(isAdminUser(null)).toBe(false);
  });
});
