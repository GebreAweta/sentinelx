# Frontend implementation notes

## Scope

All application data is loaded from the documented FastAPI v1 contract through the same-origin
Next.js BFF (`/api/v1/*`). The browser never receives backend URLs, credentials, or tokens in
localStorage. No production code uses `any`.

Route protection uses the Next.js 16 `proxy.ts` convention (the renamed Middleware API). It performs
an optimistic cookie check only; admin access is re-verified against the backend in the admin layout.

## API assumptions

The backend implementation was not present in the workspace, so the frontend was built against
`docs/API_SPECIFICATION.md`. Where the spec leaves response shapes open, Zod schemas are additive
and normalizers accept the common aliases documented by the spec:

- List endpoints may return either `{ items, meta }` or a bare array. Missing pagination fields fall
  back to the requested page size rather than inventing totals.
- Dashboard metrics, admin summaries, system health, team, and integrations may be nested under
  `data`, `items`, or documented plural keys; absent values render as `—` or empty states.
- Session identity is read from `/api/v1/auth/me` (server-side fallbacks: `/users/me`, `/me`) and
  accepts either a bare user object or `{ user: ... }`.
- Authentication cookies are `sid`, `refresh`, and `csrf`. Mutations send `X-CSRF-Token` from the
  readable `csrf` cookie; only these three cookies are forwarded upstream.
- A backend 401 on an application route triggers one transparent refresh (`POST /auth/refresh`)
  and a replay of the original request; the browser client also retries once and dispatches a
  session-expired event if refresh fails.
- Scan actions use the documented `POST /scans/{id}/cancel`; no resume endpoint is assumed.
- Report downloads stream through `/reports/{id}/download` with server-provided filename.

## Tests

- `npm test -- --run` — Vitest unit tests for BFF cookie/CSRF/header handling, response
  normalization/pagination, form validation, and API client error/refresh behavior.
- `npm run test:e2e` — Playwright tests for login, dashboard data loading, asset registration, scan
  start, and unauthorized redirect. All backend traffic is intercepted with controlled fixtures;
  no real backend or third-party service is contacted.

## Dependencies added

Next.js 16, React 19, TypeScript, Tailwind 4, Radix UI primitives, React Hook Form, Zod, TanStack
Query v5, Recharts, Lucide, Sonner, Vitest, Testing Library, jsdom, ESLint, and Playwright. Exact
versions are pinned in `package.json` / `package-lock.json`.

## Known blockers

- The backend was not present during development. Integration verification against the live
  FastAPI service remains outstanding; frontend behavior is spec-driven and fixture-tested.
- Playwright browser binaries may need `npx playwright install chromium` in environments where they
  are not preinstalled.
- ESLint reports React Compiler "incompatible library" warnings for React Hook Form `watch()` calls.
  These are advisory (0 errors) and expected with the required RHF stack.
