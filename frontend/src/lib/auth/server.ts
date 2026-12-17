import 'server-only';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { COOKIE_NAMES } from '@/lib/constants';
import { userSchema, type User } from '@/lib/api/schemas';
import { isAdminUser } from '@/lib/auth/client';
import { unwrapIdentityPayload } from '@/lib/auth/session';

export function backendOrigin(): string | null {
  const raw = process.env.BACKEND_ORIGIN;
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

export async function getBackendCookieHeader(): Promise<string | null> {
  const store = await cookies();
  const names = [COOKIE_NAMES.access, COOKIE_NAMES.refresh, COOKIE_NAMES.csrf];
  const values = names.flatMap((name) => {
    const value = store.get(name)?.value;
    return value ? [`${name}=${encodeURIComponent(value)}`] : [];
  });
  return values.length ? values.join('; ') : null;
}

async function fetchCandidate(paths: string[]): Promise<User | null> {
  const origin = backendOrigin();
  const cookie = await getBackendCookieHeader();
  if (!origin || !cookie) return null;
  for (const path of paths) {
    try {
      const response = await fetch(new URL(path, origin), {
        headers: { Cookie: cookie, Accept: 'application/json' },
        cache: 'no-store',
        signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) continue;
      const payload: unknown = await response.json().catch(() => null);
      const result = userSchema.safeParse(unwrapIdentityPayload(payload));
      if (result.success) return result.data;
    } catch {
      // Try the next supported identity endpoint.
    }
  }
  return null;
}

export async function getSessionUser(): Promise<User | null> {
  return fetchCandidate(['/api/v1/auth/me', '/api/v1/users/me', '/api/v1/me']);
}

export function isPlatformAdmin(user: User | null): boolean {
  return isAdminUser(user);
}

export async function requirePlatformAdmin(): Promise<User> {
  const user = await getSessionUser();
  if (!user) redirect('/login?next=/admin');
  if (!isPlatformAdmin(user)) redirect('/dashboard?error=forbidden');
  return user;
}
