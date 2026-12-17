import { NextResponse, type NextRequest } from 'next/server';
import { COOKIE_NAMES } from '@/lib/constants';

const PROTECTED_PREFIXES = [
  '/dashboard',
  '/assets',
  '/scans',
  '/vulnerabilities',
  '/reports',
  '/monitoring',
  '/integrations',
  '/team',
  '/billing',
  '/settings',
  '/admin',
];

/**
 * Next.js 16 Proxy (formerly Middleware): optimistic cookie check only.
 * Admin authorization is re-verified against the backend in the admin layout;
 * a cookie alone never grants platform-admin access.
 */
export function proxy(request: NextRequest): NextResponse {
  const { pathname, search } = request.nextUrl;
  const isProtected = PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );
  if (!isProtected) return NextResponse.next();

  if (!request.cookies.has(COOKIE_NAMES.access)) {
    const login = new URL('/login', request.url);
    login.searchParams.set('next', `${pathname}${search}`);
    return NextResponse.redirect(login);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!api|_next/static|_next/image|favicon.ico|robots.txt|sitemap.xml|.*\\..*).*)'],
};
