# SentinelX backend

FastAPI public API, isolated authorization gate, Celery workers and Alembic
migrations for SentinelX.

## Layout

- `app/main.py` — public API (`uvicorn app.main:app`)
- `app/gate.py` — scanner authorization gate (`uvicorn app.gate:app`, port 8001)
- `app/api/v1/` — versioned HTTP endpoints
- `app/security/` — auth, CSRF, cookies, encryption, rate limits, audit helpers
- `app/repositories/` — tenant-scoped data access
- `app/services/` — domain logic; AI provider logic is owned by `app.ai`
- `app/workers/` — Celery apps and task wrappers
- `migrations/` — Alembic environment and initial schema (RLS, audit chain, grants)
- `tests/` — integration and security regression tests

## Setup

The backend reads the repository-root `.env` (see `.env.example`). Run from the
repository root:

```bash
make install-backend
make migrate
make test-backend
```

To run processes directly from `backend/`:

```bash
uvicorn app.main:app --reload
uvicorn app.gate:app --port 8001
celery -A app.workers.celery_app:celery_app worker -Q api,scans
celery -A app.workers.celery_app:celery_app beat
```

The scanner dispatch worker uses the separate Celery app in
`app.workers.celery_app:dispatch_app` and the isolated `SCANNER_REDIS_URL`.

## Database roles

Migrations create `sentinelx_app` and `sentinelx_gate` with `NOLOGIN` when they
do not exist. The PostgreSQL init script
`infrastructure/docker/postgres/init/01-roles.sh` must run first to create them
as `LOGIN` roles with the passwords in `.env`. The application role has no
`BYPASSRLS`; tenant identity is installed per transaction through `SET LOCAL`
and enforced by RLS policies as a backstop.

## Platform administrators

The first account registered with `PLATFORM_ADMIN_EMAIL` becomes a platform
administrator. To promote an existing account:

```bash
python -m app.cli promote-admin --email you@example.com
```

## Response conventions

- Single resources: `{"data": ...}`
- Collections: `{"items": [...], "meta": {...}}`
- Errors: `{"error": {"code": ..., "message": ..., "request_id": ..., "details": {}}}`

Mutations require the `X-CSRF-Token` header to match the `csrf` cookie. Obtain
the cookie with `GET /health` first when calling the API outside a browser.
