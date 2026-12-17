# SentinelX Deployment and Operations

This document describes a single-host, production-shaped deployment using
`docker-compose.yml`. The target environment uses **rootless Podman behind the
Docker CLI**: host ports are >=1024 (`8080` -> container `80`, `8443` ->
container `443`). Do not add host firewall rules or publish PostgreSQL/Redis.

## 1. Prerequisites

- Docker Compose v2 or Podman Compose (the `Makefile` detects either).
- Python 3.12+ for migrations, backup tooling and the HTTP security harness.
- A trusted TLS certificate/private key for the public hostname.
- A secrets store (Vault, systemd credentials, SOPS, cloud secret manager, or a
  root-only file). `.env` is **not** a production secret store.
- Prometheus/Grafana if using `infrastructure/monitoring/`; no monitoring port
  is published by the Compose file.

No active scanning against third-party targets is performed by deployment or
CI. All scans require a verified asset and an active authorization grant.

## 2. Secrets management

Generate values locally; never commit them:

```bash
./scripts/generate-secrets.sh --output "$HOME/.config/sentinelx/secrets.env"
chmod 600 "$HOME/.config/sentinelx/secrets.env"
```

The script writes 11 values (mode 0600) and prints no secret material. Merge
them into `.env`, then update `DATABASE_URL`, `GATE_DATABASE_URL`,
`MIGRATION_DATABASE_URL`, `REDIS_URL`, `CELERY_BROKER_URL`,
`CELERY_RESULT_BACKEND`, `SCANNER_REDIS_URL` and `SCANNER_RESULT_BACKEND` so
their embedded passwords match. Delete the temporary secrets file afterwards.

Rules:

- `POSTGRES_USER` is the **migration owner only**. Runtime workloads use
  `sentinelx_app` (DML, no `BYPASSRLS`, no `CREATEDB`) and `sentinelx_gate`
  (SELECT-only with `default_transaction_read_only=on`).
- Rotate `SECRET_KEY`, `JWT_SECRET_KEY`, `CSRF_SECRET`, `REPORT_SIGNING_SECRET`,
  `ENCRYPTION_KEY`, database/Redis passwords and `SCANNER_SERVICE_TOKEN` on a
  schedule and immediately after any suspected exposure. Rotating
  `ENCRYPTION_KEY` requires re-encrypting existing encrypted fields; plan a
  maintenance window.
- Set `ENVIRONMENT=production` and `DEBUG=false`. Never enable `--reload` or
  bind backend/scanner ports to the host in production.
- Provider keys (`AI_API_KEY`, SMTP credentials) are optional; unavailable
  integrations must fail explicitly rather than simulate success.

## 3. TLS termination

Nginx is the only TLS endpoint. It terminates TLS, sets security headers,
hides upstream/server banners, rate-limits auth endpoints and applies extended
timeouts to report requests. Application traffic is forwarded to the Next.js
BFF; only `/health` and `/ready` are proxied directly to FastAPI, and only
from loopback/RFC1918/ULA source addresses.

1. Place a certificate pair in `infrastructure/nginx/certs/` as one of
   `tls.crt`+`tls.key`, `fullchain.pem`+`privkey.pem`, or `cert.pem`+`key.pem`.
   Generated development certificates are ignored by that directory's
   `.gitignore` and must never be deployed.
2. Set `NGINX_TLS_MODE=require` via a deployment override so the container
   refuses to start without a real certificate. In `auto` mode it generates
   an ephemeral self-signed certificate and logs a loud warning — development
   only.
3. Review `infrastructure/nginx/conf.d/tls.conf.template` for protocol,
   cipher, HSTS and optional mTLS settings before going live. Start HSTS with
   a short `max-age` and add `includeSubDomains` only when every subdomain is
   TLS-ready.
4. With host port `8080`, plaintext requests to `localhost` are served for
   local development; requests with any other Host header receive a `301` to
   `https://<host>:8443`. Production deployments should use the standard
   80/443 mapping behind the edge and keep the redirect enabled.

Verify after rollout:

```bash
openssl s_client -connect localhost:8443 -servername sentinelx.example.com </dev/null
curl -k -sS -o /dev/null -w '%{http_code}\n' https://localhost:8443/api/health
curl -k -sSI https://localhost:8443/ | grep -iE 'strict-transport|x-content-type|content-security'
```

## 4. Network policy rationale

| Network | Members | Rule |
|---|---|---|
| `edge` | nginx, frontend | Only nginx publishes ports; it reaches the BFF, never Postgres/Redis. |
| `app` (internal) | frontend, backend, workers | Application tier; no host publication. |
| `data` (internal) | backend, workers, authorization-gate, postgres, redis | Only the app/gate roles reach Postgres; Redis requires a password. |
| `broker` (internal) | backend workers, scanner-worker, redis-scanner | Separate broker so scanner jobs cannot reach application queues or data. |
| `scanner` | authorization-gate, egress-proxy, scanner-worker | Scanner receives no DB/Redis credentials; all egress goes through the gate and DNS-pinning proxy. |

The scanner must never be attached to `app` or `data`. Do not publish ports
for PostgreSQL, Redis, the gate, or the egress proxy. Use a distinct service
credential (`SCANNER_SERVICE_TOKEN`) for gate/proxy calls. Restrict egress at
the host/container runtime to the configured proxy and required DNS resolver;
deny link-local metadata addresses (`169.254.169.254`, `fd00:ec2::254`).

## 5. First deployment

```bash
git clone <repository> sentinelx && cd sentinelx
cp .env.example .env
# Fill every CHANGE_ME value from your secret store; see section 2.
docker compose -f docker-compose.yml run --rm backend alembic upgrade head
docker compose -f docker-compose.yml up -d --build
```

On a fresh PostgreSQL data directory,
`infrastructure/docker/postgres/init/01-roles.sh` creates the least-privilege
roles and grants. If the volume already exists, re-run the SQL manually with
the same environment or recreate the volume in a maintenance window; the
script is idempotent.

Initial data is created **only through the API/UI**: register the first owner
(`POST /api/v1/auth/register`), then use the documented endpoints for assets,
verification, grants and policy. Platform-admin promotion uses the documented
CLI, not direct SQL.

## 6. Health and readiness

| URL | Meaning | Consumer |
|---|---|---|
| `GET http://localhost:8080/api/health` | Frontend BFF liveness | Edge/local checks |
| `GET http://localhost:8080/health` | Backend liveness (private source IPs only) | Monitoring |
| `GET http://localhost:8080/ready` | DB, Redis, migration version, queue connectivity (private source IPs only) | Monitoring, rollout gate |

```bash
curl --noproxy '*' -fsS http://127.0.0.1:8080/health
curl --noproxy '*' -fsS http://127.0.0.1:8080/ready
docker compose -f docker-compose.yml ps
```

Do not mark a rollout successful until `/ready` returns ready and one
authenticated API request succeeds. Container healthchecks are defined for
nginx, frontend, backend, gate, egress proxy and scanner worker.

## 7. Migrations, backup and restore

Migrations are owned by `POSTGRES_USER`; runtime roles intentionally cannot
perform DDL.

```bash
# Apply (use the production file, not the dev overlay)
docker compose -f docker-compose.yml run --rm backend alembic upgrade head

# Backup (custom-format, integrity-checked; filename only is printed)
./scripts/backup.sh
BACKUP_RETENTION_DAYS=30 ./scripts/backup.sh

# Restore (destructive; stops application writers first)
SENTINELX_ASSUME_YES=1 ./scripts/restore.sh backups/sentinelx-sentinelx-<stamp>.dump
```

Both scripts default to `-f docker-compose.yml`; set
`SENTINELX_COMPOSE_FILES='-f docker-compose.yml -f docker-compose.dev.yml'` for
local development. Take a backup before every migration and before any
rollback that touches data. Store backups encrypted and off-host. Verify
restores regularly in a staging environment; an unverified backup is not a
backup.

## 8. Rollback

1. Stop accepting new work (pause scan submission and recurring monitoring
   rules) and record current image digests.
2. For an application-only regression, redeploy the previous image tags with
   a compose override and keep the current database schema if compatible.
3. For an incompatible schema, restore the pre-migration backup with
   `scripts/restore.sh` and redeploy the previous images. Do not blindly run
   `alembic downgrade` on a database that has received new writes; review the
   migration first.
4. Re-run `/ready`, the root HTTP harness (`python3 -m pytest -q tests`) and
   `docs/SECURITY_VALIDATION.md` checks before reopening traffic.

## 9. Operational runbook

Alerts are defined in `infrastructure/monitoring/prometheus/alerts.yml`;
metrics assumptions are documented in `infrastructure/monitoring/README.md`.

| Alert / symptom | First actions |
|---|---|
| `SentinelxServiceDown` / `SentinelxPublicProbeFailing` | Check `docker compose ps`, container health and logs; verify TLS certificate expiry and edge config with `nginx -t`. Do not restart Postgres before securing a backup. |
| `SentinelxScanQueueGrowing` | Check celery-worker/scanner-worker logs and Redis connectivity; confirm the gate is healthy; pause new submissions before scaling workers. |
| `SentinelxAuthFailureRateHigh` / `SentinelxAuthFailureBurst` | Confirm edge 429 counts and `Retry-After`, inspect `audit_logs`, throttle or block offending ranges at an upstream proxy (no host firewall changes on this environment), and check for account lockout bypass. |
| `SentinelxEgressDenialsElevated` | Treat as possible SSRF/authorization-gate abuse. Review denial reasons, job IDs, grant validity and pinned IPs; suspend the affected organization's scan policy if needed. |
| Audit hash-chain verification failure | Preserve logs and database snapshot, isolate the writer, and follow the incident-response process; `audit_logs` is append-only. |
| Suspected secret exposure | Rotate the affected values, revoke sessions/tokens, redeploy, and record the incident. Never paste secret values into tickets or chat. |

Logs are JSON with request/organization IDs and must remain free of tokens,
passwords and verification challenges. Production error responses use the
documented error envelope only; stack traces must not reach clients.

Security evidence and the status of the 16 required checks live in
[SECURITY_VALIDATION.md](SECURITY_VALIDATION.md). Do not mark a check as passed
without an executed command and captured result.
