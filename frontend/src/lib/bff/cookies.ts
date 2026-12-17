import { COOKIE_NAMES } from '@/lib/constants';

const MUTATIONS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const FORWARDED_REQUEST_HEADERS = new Set([
  'accept',
  'accept-language',
  'content-type',
  'cache-control',
  'if-none-match',
]);
const STRIPPED_RESPONSE_HEADERS = new Set([
  'set-cookie',
  'server',
  'x-powered-by',
  'via',
  'connection',
  'content-length',
  'transfer-encoding',
  'x-backend-origin',
  'x-backend-url',
]);

export function isMutation(method: string): boolean {
  return MUTATIONS.has(method.toUpperCase());
}

export function readCookie(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      try {
        return decodeURIComponent(part.slice(separator + 1).trim());
      } catch {
        return part.slice(separator + 1).trim();
      }
    }
  }
  return null;
}

/** Only authentication cookies are forwarded; unrelated browser cookies stay at the edge. */
export function buildBackendCookieHeader(cookieHeader: string | null): string | null {
  if (!cookieHeader) return null;
  const values = [COOKIE_NAMES.access, COOKIE_NAMES.refresh, COOKIE_NAMES.csrf].flatMap((name) => {
    const value = readCookie(cookieHeader, name);
    return value ? [`${name}=${encodeURIComponent(value)}`] : [];
  });
  return values.length > 0 ? values.join('; ') : null;
}

export function buildProxyHeaders(requestHeaders: Headers): Headers {
  const headers = new Headers();
  for (const [name, value] of requestHeaders.entries()) {
    if (FORWARDED_REQUEST_HEADERS.has(name.toLowerCase())) headers.set(name, value);
  }
  return headers;
}

/** Double-submit CSRF: the readable cookie value is copied into a header on mutations. */
export function attachCsrfToken(headers: Headers, cookieHeader: string | null): void {
  const token = readCookie(cookieHeader, COOKIE_NAMES.csrf);
  if (token) headers.set('X-CSRF-Token', token);
}

/** Rebuild a backend Set-Cookie value without leaking internal domains or unsafe attributes. */
export function normalizeSetCookie(value: string, secure: boolean): string | null {
  const sanitized = value.replace(/[\r\n]/g, '');
  const segments = sanitized.split(';').map((part) => part.trim());
  const pair = segments[0];
  if (!pair) return null;
  const separator = pair.indexOf('=');
  if (separator < 1) return null;
  const name = pair.slice(0, separator).trim();
  const cookieValue = pair.slice(separator + 1).trim();
  if (!/^[A-Za-z0-9_.-]+$/.test(name) || !cookieValue) return null;

  const isAuthCookie = name === COOKIE_NAMES.access || name === COOKIE_NAMES.refresh;
  const isCsrfCookie = name === COOKIE_NAMES.csrf;
  const lifetime = segments.filter((part) => /^(Max-Age|Expires)\s*=/i.test(part));

  const attributes = [
    `${name}=${cookieValue}`,
    'Path=/',
    'SameSite=Strict',
    ...lifetime,
    ...(secure ? ['Secure'] : []),
    ...(isAuthCookie ? ['HttpOnly'] : []),
  ];
  if (isCsrfCookie && isAuthCookie) return null;
  return attributes.join('; ');
}

export function mergeCookieHeader(base: string | null, updates: string[]): string {
  const cookies = new Map<string, string>();
  if (base) {
    for (const part of base.split(';')) {
      const separator = part.indexOf('=');
      if (separator > 0) cookies.set(part.slice(0, separator).trim(), part.slice(separator + 1).trim());
    }
  }
  for (const value of updates) {
    const pair = value.split(';')[0] ?? '';
    const separator = pair.indexOf('=');
    if (separator > 0) cookies.set(pair.slice(0, separator).trim(), pair.slice(separator + 1).trim());
  }
  return [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
}

export function copyResponseHeaders(source: Headers): Headers {
  const headers = new Headers();
  for (const [name, value] of source.entries()) {
    if (!STRIPPED_RESPONSE_HEADERS.has(name.toLowerCase())) headers.set(name, value);
  }
  headers.set('Cache-Control', 'no-store');
  headers.set('X-Content-Type-Options', 'nosniff');
  return headers;
}

export function setCookiesOnResponse(response: Headers, values: string[], secure: boolean): void {
  for (const value of values) {
    const normalized = normalizeSetCookie(value, secure);
    if (normalized) response.append('Set-Cookie', normalized);
  }
}
