import { NextResponse, type NextRequest } from 'next/server';
import {
  attachCsrfToken,
  buildBackendCookieHeader,
  buildProxyHeaders,
  copyResponseHeaders,
  isMutation,
  mergeCookieHeader,
  setCookiesOnResponse,
} from '@/lib/bff/cookies';
import { COOKIE_NAMES } from '@/lib/constants';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

type RouteContext = { params: Promise<{ path: string[] }> };

const REQUEST_TIMEOUT_MS = 30_000;

function backendOrigin(): string | null {
  const raw = process.env.BACKEND_ORIGIN;
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.username || url.password) return null;
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return url.origin;
  } catch {
    return null;
  }
}

function errorResponse(status: number, code: string, message: string): NextResponse {
  return NextResponse.json(
    { error: { code, message, request_id: crypto.randomUUID() } },
    {
      status,
      headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' },
    },
  );
}

function safeSegment(segment: string): boolean {
  return segment.length > 0 && segment !== '.' && segment !== '..' && !segment.includes('/');
}

function resolvePath(segments: string[]): string | null {
  if (segments[0] !== 'v1' || segments.length < 2) return null;
  const rest = segments.slice(1);
  if (!rest.every(safeSegment)) return null;
  return `/api/v1/${rest.join('/')}`;
}

async function callBackend(
  origin: string,
  path: string,
  request: NextRequest,
  headers: Headers,
  body: ArrayBuffer | undefined,
): Promise<Response> {
  const url = new URL(path, origin);
  for (const [key, value] of request.nextUrl.searchParams.entries()) url.searchParams.append(key, value);
  return fetch(url, {
    method: request.method,
    headers,
    body,
    cache: 'no-store',
    redirect: 'manual',
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

async function refreshSession(cookieHeader: string | null): Promise<Set<string> | null> {
  const origin = backendOrigin();
  if (!origin || !cookieHeader) return null;
  const headers = new Headers({ 'Content-Type': 'application/json', Accept: 'application/json' });
  const backendCookies = buildBackendCookieHeader(cookieHeader);
  if (backendCookies) headers.set('Cookie', backendCookies);
  attachCsrfToken(headers, cookieHeader);
  try {
    const response = await fetch(new URL('/api/v1/auth/refresh', origin), {
      method: 'POST',
      headers,
      body: '{}',
      cache: 'no-store',
      redirect: 'manual',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    if (!response.ok) return null;
    return new Set(response.headers.getSetCookie());
  } catch {
    return null;
  }
}

async function proxy(request: NextRequest, context: RouteContext): Promise<NextResponse> {
  const { path } = await context.params;
  const targetPath = resolvePath(path);
  if (!targetPath) return errorResponse(404, 'NOT_FOUND', 'Resource not found');

  const origin = backendOrigin();
  if (!origin) return errorResponse(502, 'UPSTREAM_UNAVAILABLE', 'Upstream service is unavailable');

  const cookieHeader = request.headers.get('cookie');
  const headers = buildProxyHeaders(request.headers);
  headers.set('Accept', headers.get('Accept') ?? 'application/json');
  if (isMutation(request.method)) attachCsrfToken(headers, cookieHeader);
  const backendCookies = buildBackendCookieHeader(cookieHeader);
  if (backendCookies) headers.set('Cookie', backendCookies);

  const hasBody = request.method !== 'GET' && request.method !== 'HEAD';
  let body: ArrayBuffer | undefined;
  if (hasBody) {
    try {
      body = await request.arrayBuffer();
    } catch {
      return errorResponse(400, 'INVALID_REQUEST', 'Request body could not be read');
    }
  }

  const isAuthRoute = path[1] === 'auth' || path[1] === 'health';
  const secure = process.env.NODE_ENV !== 'development';

  try {
    let backendResponse = await callBackend(origin, targetPath, request, headers, body);
    let setCookies = backendResponse.headers.getSetCookie();

    // Transparent access-token rotation: refresh once, then replay the original call.
    if (backendResponse.status === 401 && !isAuthRoute && cookieHeader?.includes(`${COOKIE_NAMES.refresh}=`)) {
      const refreshed = await refreshSession(cookieHeader);
      if (refreshed) {
        const nextCookieHeader = mergeCookieHeader(cookieHeader, [...refreshed]);
        const retryHeaders = new Headers(headers);
        const retryCookies = buildBackendCookieHeader(nextCookieHeader);
        if (retryCookies) retryHeaders.set('Cookie', retryCookies);
        if (isMutation(request.method)) attachCsrfToken(retryHeaders, nextCookieHeader);
        backendResponse = await callBackend(origin, targetPath, request, retryHeaders, body);
        setCookies = [...refreshed, ...backendResponse.headers.getSetCookie()];
      }
    }

    const responseHeaders = copyResponseHeaders(backendResponse.headers);
    setCookiesOnResponse(responseHeaders, setCookies, secure);
    return new NextResponse(backendResponse.body, {
      status: backendResponse.status,
      statusText: backendResponse.status >= 500 ? 'Bad Gateway' : undefined,
      headers: responseHeaders,
    });
  } catch {
    return errorResponse(502, 'UPSTREAM_UNAVAILABLE', 'Upstream service is unavailable');
  }
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
export const HEAD = proxy;
export const OPTIONS = proxy;
