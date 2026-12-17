# SentinelX frontend

Next.js 16 App Router BFF and UI. All application data is fetched from the backend through the
same-origin BFF at `/api/v1/*`; the browser never sees `BACKEND_ORIGIN`, secrets, or auth tokens in
localStorage.

## Local development

```bash
npm install
npm run dev
```

Server-side environment (never exposed to the browser):

- `BACKEND_ORIGIN` — internal FastAPI origin (default `http://backend:8000`).
- `FRONTEND_ORIGIN` — public origin, used for links only.
- `NODE_ENV` — `Secure` is applied to forwarded cookies outside development.

## Stages

- `deps` — dependency stage used by `docker-compose.dev.yml` for hot reload.
- `builder` — production build.
- `runner` — non-root standalone server with `/api/health` for Compose healthchecks.

## Checks

```bash
npm run typecheck
npm run lint
npm test -- --run
npm run test:e2e
```

Unit tests cover BFF cookie/CSRF handling, response normalization, form validation, and the API
client. Playwright E2E tests use controlled fixtures via `page.route()` and never contact a real
backend or third-party service.
