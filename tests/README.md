# Root security integration harness

HTTP-only checks against a **running** SentinelX stack. No application code is
imported and no results are invented: if the edge is unreachable, tests are
skipped with an explicit reason.

## Requirements

```bash
python3 -m pip install 'httpx>=0.27' 'pytest>=8'
```

## Run

```bash
make dev-up && make migrate
python3 -m pytest -q tests
# or just tenant isolation:
./scripts/check-tenant-isolation.sh
```

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `SENTINELX_BASE_URL` | `http://127.0.0.1:8080` | Public edge origin (host ports are >=1024 on this rootless Podman host). |
| `SENTINELX_HEALTH_PATH` | `/api/health` | Route used for the reachability probe. |
| `SENTINELX_GATE_URL` | unset | Optional internal authorization-gate URL; gate test skips without it. |
| `SENTINELX_GATE_AUTHORIZE_PATH` | `/authorize` | Gate route for the optional rejection check. |
| `SENTINELX_RATE_LIMIT_ATTEMPTS` | `30` | Number of failed logins used to assert throttling. |

TLS verification is disabled because development uses a self-signed
certificate; this harness sends no real credentials. Rate-limit tests use a
unique throwaway email so they do not lock out real accounts.

Results belong in `docs/SECURITY_VALIDATION.md`; update that document only
after an actual run against the target environment.
