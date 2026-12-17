# SentinelX

Multi-tenant, authorized attack-surface monitoring and vulnerability management platform.

> Scanning is performed **only** on assets whose ownership has been verified and whose authorization grant is active. Unauthorized targets are rejected by design.

## Status

This repository contains a production-oriented implementation composed of:

- `backend/` — FastAPI, SQLAlchemy 2, Alembic, Celery, PostgreSQL RLS, Redis
- `frontend/` — Next.js App Router + BFF, TypeScript strict, Tailwind, shadcn/ui
- `scanner/` — isolated scanning engine with authorization gate, DNS-pinning egress proxy, safe adapters
- `infrastructure/` — Docker, Nginx, monitoring configuration
- `docs/` — architecture, database, API, security, threat model, deployment, validation

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the trust model and [docs/API_SPECIFICATION.md](docs/API_SPECIFICATION.md) for the API contract.

**Verified locally on 2026-11-24 and revalidated after the 2026-11-27 host restart:** `make verify` passes (37 backend tests, 31 frontend unit tests, 14 security tests, Ruff/mypy/TypeScript clean, `npm audit` clean), scanner tests pass (130), AI tests pass (37), frontend E2E passes (11), production build succeeds (31 routes), the root HTTP suite passes (7 passed, 1 expected skip), and a controlled live scan of an isolated local fixture completed with the HTTP module `ok`. All 16 required security checks have executed evidence in [docs/SECURITY_VALIDATION.md](docs/SECURITY_VALIDATION.md). This is local validation, not production deployment approval.

## Requirements

- Python 3.12+ (host environment verified with 3.14)
- Node.js 20+ (verified with 24)
- Docker Compose or Podman Compose (this Kali host uses rootless Podman behind the Docker CLI)
- 8 GB+ RAM recommended

No system packages are installed by this project. Python dependencies live in `.venv`; frontend dependencies live in `frontend/node_modules`.

## Quick start

```bash
cp .env.example .env
# Replace every CHANGE_ME value in .env, especially secrets and DB password.
make venv
make install-frontend
make socket-up          # optional: verifies/recreates the rootless Podman API socket
make dev-up             # also recreates the socket automatically if missing
make migrate
make fixture-up         # optional: restores the isolated local scan fixture
```

`make dev-up` and every other Compose target call `scripts/compose.sh`, which recreates
`$XDG_RUNTIME_DIR/podman/podman.sock` (normally `/run/user/1000/podman/podman.sock`) after a
host/harness restart. This avoids the `Cannot connect to the Docker daemon` error without
sudo or system changes. If a build is interrupted, rerun `make dev-up`; images are cached.

Open <http://localhost:8080>. The development overlay sets `NGINX_TLS_MODE=optional`, so no certificate is required locally. For `make up` (production-shaped), generate certificates first with `./infrastructure/nginx/certs/generate-dev-cert.sh` for testing or mount real certificates; `NGINX_TLS_MODE=require` fails closed without them. Nginx maps host port `8080` to container port `80` (and `8443` to `443`) because the environment uses rootless Podman.

To confirm the stack is healthy after a restart:

```bash
curl -fsS http://127.0.0.1:8080/api/health   # {"status":"ok",...}
curl -fsS http://127.0.0.1:8080/ready        # all checks true
make fixture-up                              # egress proxy reaches http://198.20.0.10/ (HTTP 200)
.venv/bin/python -m pytest -q -rs tests      # 7 passed, 1 expected skip
```

Local dev admin credentials (dev overlay only; rotate before sharing or deploying):
`dev-admin@sentinelx.example.com` / `SxDev!8c09640082089`. After sign-in,
`/auth/me` reports `is_platform_admin: true` and the admin lands on `/admin`.

The first registered account creates an organization and becomes its OWNER. To create a platform administrator, set `PLATFORM_ADMIN_EMAIL` in `.env` before the first migration, or promote an existing user with:

```bash
make shell-backend
python -m app.cli promote-admin --email you@example.com
```

Sign-in redirects on the backend flag, not the organization role: platform
admins land on `/admin`, everyone else on `/dashboard`. The public pricing page
reads the anonymous catalog at `GET /api/v1/public/plans`; tenant billing data
remains authenticated. Domain verification shows the DNS TXT or well-known
challenge value once at issuance; it is never persisted in readable form or
returned again by status/history endpoints.

## Development commands

Run `make help` for the full list. Key targets:

| Command | Purpose |
|---|---|
| `make socket-up` | Ensure the rootless Podman API socket is ready |
| `make fixture-up` | Restore the isolated local scan fixture and egress route |
| `make dev-up` / `make dev-down` | Start/stop the development stack |
| `make migrate` | Apply Alembic migrations |
| `make test-backend` | Backend tests |
| `make test-frontend` | Frontend typecheck, lint, unit tests |
| `make test-security` | Security tests and dependency audits |
| `make verify` | Full verification gate |
| `.venv/bin/python -m pytest -q scanner/tests` | Scanner authorization and egress-safety suite |
| `.venv/bin/python -m pytest -q backend/app/ai/tests` | AI safety and schema suite |
| `cd frontend && npm run test:e2e` | Browser E2E flow suite |
| `make backup` | Compressed PostgreSQL backup |
| `make dev-logs` | Follow service logs |

If Nginx starts returning 504 after a frontend image or container is replaced
(for example following `npm audit fix`), recreate Nginx as well — its upstream
DNS cache still points at the previous container IP:
`./scripts/compose.sh up -d --force-recreate nginx`. This is documented on the
nginx service in `docker-compose.yml`.

## Security model

- Tenant isolation is enforced by membership checks **and** PostgreSQL Row-Level Security with transaction-scoped context.
- Passwords use Argon2id; refresh tokens rotate and are stored hashed; cookies are HttpOnly/SameSite; mutations require CSRF tokens.
- The scanner network cannot reach PostgreSQL, Redis, or the main API. It uses a dedicated broker plus an authorization gate and a DNS-pinning egress proxy.
- AI findings are treated as untrusted data. AI output is advisory, schema-validated, and cannot trigger scans or policy changes.

Read [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before deploying.

## Known limitations

- No payment provider is enabled by default; plans are assigned by platform admins and checkout returns an explicit `NOT_CONFIGURED` error.
- IP ownership requires the documented manual administrator workflow.
- OWASP ZAP passive scanning is optional and disabled unless `ZAP_ENABLED=true` and the runner image is available.
- AI features require an OpenAI-compatible or Anthropic endpoint; otherwise they return `AI_NOT_CONFIGURED`.
- The Compose topology targets a single host, not a high-availability Kubernetes deployment.
- Live ZAP integration was not exercised because ZAP/zaproxy is not installed; scanner unit tests cover the disabled/unconfigured path.
- `pip-audit` is not installed in the project `.venv`; `npm audit` reported 0 high/critical frontend vulnerabilities.
- Production TLS-required mode was not exercised against the dev overlay, which intentionally sets `NGINX_TLS_MODE=optional`.
- The local validation has no release SHA because the work is uncommitted; image IDs are recorded in `docs/evidence/environment.txt`.
