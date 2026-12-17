import { describe, expect, it } from 'vitest';
import {
  attachCsrfToken,
  buildBackendCookieHeader,
  buildProxyHeaders,
  copyResponseHeaders,
  isMutation,
  mergeCookieHeader,
  normalizeSetCookie,
  readCookie,
} from '@/lib/bff/cookies';

describe('BFF cookie and header helpers', () => {
  it('reads only the requested cookie and decodes its value', () => {
    expect(readCookie('sid=access%20token; refresh=rotating; theme=dark', 'refresh')).toBe('rotating');
    expect(readCookie(null, 'sid')).toBeNull();
  });

  it('forwards only authentication cookies to the backend', () => {
    expect(buildBackendCookieHeader('sid=abc; refresh=def; csrf=ghi; tracking=bad')).toBe(
      'sid=abc; refresh=def; csrf=ghi',
    );
    expect(buildBackendCookieHeader('tracking=bad')).toBeNull();
  });

  it('injects CSRF only for state-changing requests', () => {
    expect(isMutation('PATCH')).toBe(true);
    expect(isMutation('GET')).toBe(false);
    const headers = new Headers({ 'Content-Type': 'application/json', Authorization: 'Bearer secret' });
    expect(buildProxyHeaders(headers).has('authorization')).toBe(false);
    attachCsrfToken(headers, 'csrf=double-submit');
    expect(headers.get('X-CSRF-Token')).toBe('double-submit');
  });

  it('normalizes backend cookies without internal domains and with safe attributes', () => {
    const value =
      'sid=opaque; Domain=backend.internal; Path=/api; HttpOnly; SameSite=None; Max-Age=900';
    const normalized = normalizeSetCookie(value, true);
    expect(normalized).toContain('Path=/');
    expect(normalized).toContain('HttpOnly');
    expect(normalized).toContain('Secure');
    expect(normalized).toContain('Max-Age=900');
    expect(normalized).not.toContain('Domain=');
    expect(normalized).not.toContain('SameSite=None');
  });

  it('never marks the CSRF cookie HttpOnly', () => {
    const normalized = normalizeSetCookie('csrf=public-token; HttpOnly; Path=/', false);
    expect(normalized).toBe('csrf=public-token; Path=/; SameSite=Strict');
  });

  it('rejects malformed or header-injected cookie values', () => {
    expect(normalizeSetCookie('sid=abc\r\nSet-Cookie: evil=1', true)).not.toContain('\r\n');
    expect(normalizeSetCookie('invalid', true)).toBeNull();
  });

  it('merges refreshed cookies over the original set', () => {
    const merged = mergeCookieHeader('sid=old; refresh=old', ['sid=new; Path=/; HttpOnly', 'csrf=new; Path=/']);
    expect(merged).toContain('sid=new');
    expect(merged).toContain('refresh=old');
    expect(merged).toContain('csrf=new');
  });

  it('strips sensitive response headers', () => {
    const headers = new Headers({ 'content-type': 'application/json', server: 'internal', 'x-backend-url': 'http://backend:8000' });
    const copied = copyResponseHeaders(headers);
    expect(copied.get('content-type')).toBe('application/json');
    expect(copied.has('server')).toBe(false);
    expect(copied.has('x-backend-url')).toBe(false);
    expect(copied.get('cache-control')).toBe('no-store');
  });
});
