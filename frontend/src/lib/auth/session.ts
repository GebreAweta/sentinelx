import type { User } from '@/lib/api/schemas';
import { isAdminUser } from '@/lib/auth/client';

const AUTH_LOOP_PATHS = new Set(['/login', '/register', '/forgot-password', '/reset-password']);

/** Safe post-authentication landing page for a known user. */
export function landingPathFor(user: User | null | undefined): string {
  return isAdminUser(user) ? '/admin' : '/dashboard';
}

/**
 * Validate a `next` redirect without allowing open redirects, auth loops, or
 * privilege escalation into platform-admin routes.
 */
export function safeNextPath(value: string | null | undefined, user: User | null | undefined): string {
  const fallback = landingPathFor(user);
  if (!value) return fallback;
  const candidate = value.trim();
  if (!candidate.startsWith('/') || candidate.startsWith('//') || candidate.startsWith('/\\')) return fallback;
  if (/[\r\n]/.test(candidate)) return fallback;

  let pathname: string;
  try {
    pathname = new URL(candidate, 'http://sentinelx.invalid').pathname;
  } catch {
    return fallback;
  }
  if (AUTH_LOOP_PATHS.has(pathname)) return fallback;
  if (pathname === '/admin' || pathname.startsWith('/admin/')) {
    if (!isAdminUser(user)) return fallback;
  }
  return candidate;
}

/** Backend responses are enveloped; server helpers must unwrap them. */
export function unwrapIdentityPayload(payload: unknown): unknown {
  if (typeof payload !== 'object' || payload === null) return payload;
  const record = payload as Record<string, unknown>;
  if (record.user !== undefined) return record.user;
  if (record.data !== undefined) return unwrapIdentityPayload(record.data);
  return payload;
}
