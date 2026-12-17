# SentinelX Architecture

## Scope

SentinelX is a multi-tenant cybersecurity SaaS for authorized external attack-surface assessment. This document is the authoritative architecture contract for all implementation agents.

## Trust zones

1. **Public edge** — Nginx terminates TLS and forwards only to the Next.js BFF. No database or worker port is published.
2. **Application zone** — Next.js BFF and FastAPI. The browser never sees internal API URLs, secrets, or auth tokens beyond secure cookies and a non-sensitive CSRF token.
3. **Data zone** — PostgreSQL and Redis on an internal-only Compose network. No host port publication in production.
4. **Compute zone** — Celery API/beat workers with access to data zone and internal service APIs only.
5. **Restricted scanner zone** — scanner workers, egress proxy, Nmap runner, optional ZAP runner. No access to data/compute zones. All network egress is mediated by the egress proxy and authorization gate.
6. **AI egress** — AI service allows outbound connections only to the configured LLM provider host; no tool execution, no shell, no scan control.

## Services

| Service | Responsibility | Network |
|---|---|---|
| `nginx` | TLS termination, static asset caching, security headers | edge |
| `frontend` | Next.js App Router, BFF cookie proxy, UI | app |
| `backend` | FastAPI REST API, business rules, RLS, audit | app/data |
| `postgres` | Tenant data with RLS | data (internal) |
| `redis` | Sessions/rate-limit state, Celery broker/backend | data (internal) |
| `celery-worker` | Async scans, reports, notifications, AI jobs | compute |
| `celery-beat` | Schedules recurring scans and maintenance | compute |
| `scanner-worker` | Runs assessment adapters via egress proxy | restricted |
| `egress-proxy` | DNS pinning, CIDR deny-list, redirect revalidation, caps | restricted |
| `nmap-runner` | Fixed-path restricted port discovery | restricted |

## Request flow

```text
Browser → Nginx → Next.js BFF → FastAPI → Postgres (SET LOCAL tenant context)
                                      ↘ Redis (rate limits/sessions)
Backend → Celery → Scanner worker → Authorization Gate → Egress Proxy → target
Backend → AI service → configured LLM provider (advisory output only)
```

## Key architectural decisions

- **Sync SQLAlchemy 2 + psycopg** with FastAPI `def` endpoints and Celery tasks; simpler transaction/RLS semantics than mixing async sessions with sync workers.
- **Tenant context via ContextVar + transaction-local GUC.** No tenant ID is trusted from clients. RLS is the last line of defense.
- **Opaque rotating refresh tokens** stored hashed in Postgres; short-lived JWT access tokens; both in HttpOnly/Secure/SameSite cookies. Double-submit CSRF for state changes.
- **Scan authorization is a gate, not a flag.** Verified ownership, active grant, exact target scope, plan limits, and job identity are rechecked before every network action.
- **Scanner has no direct internet or internal network access.** It talks only to the authorization gate and egress proxy. Egress proxy re-resolves DNS and pins the IP before connecting.
- **Findings are data.** Scanner output and web content are never interpreted as AI instructions; AI output is advisory and schema-validated.
- **Provider-neutral integrations.** Email, payments, LLM, and storage are interfaces with explicit “not configured” errors rather than fake success.

## Module boundaries

- `backend/app/api/v1` — HTTP transport, validation, auth/authorization dependencies. No business rules.
- `backend/app/services` — business logic and transaction orchestration.
- `backend/app/repositories` — data access; always tenant-scoped.
- `backend/app/models` / `schemas` — persistence and API contracts.
- `backend/app/security` — password hashing, tokens, CSRF, tenant context, encryption.
- `backend/app/workers` — Celery app and thin task wrappers.
- `backend/app/integrations` — email, storage, payment adapters.
- `backend/app/ai` — provider abstraction, prompts, safety, usage accounting (owned by AI agent).
- `scanner/` — standalone engine with a single JSON entry point; no imports from backend.
- `frontend/` — UI and BFF only; no business logic.

## Deployment

`docker-compose.yml` is the production-shaped single-host definition. `docker-compose.dev.yml` overlays hot reload and exposed localhost ports for development. Host ports are ≥1024 because the environment uses rootless podman.
