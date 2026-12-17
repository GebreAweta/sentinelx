# SentinelX scanner engine

Standalone, restricted scanning engine. It imports nothing from `backend` and
has no database credentials. All target traffic goes through the egress proxy.

## Interfaces

- `scanner.api.execute_scan(job: dict) -> dict` — synchronous entry point from
  `docs/INTERNAL_CONTRACTS.md`.
- `scanner.egress.proxy:app` — FastAPI app exposing `/health`, `/fetch`, `/dns`,
  `/tls`, `/nmap`, and `/zap`.
- `scanner.workers.worker:celery_app` — consumes the `scanner` queue; the result
  JSON is written to `SCANNER_RESULT_BACKEND`.
- `scanner.workers.worker.health_ok()` — Compose liveness check.

## Authorization

A job must carry a short-lived HS256 token signed with the shared secret
(`SCANNER_AUTHORIZATION_SECRET`, `SCANNER_HMAC_SECRET`, `SCANNER_TOKEN_SECRET`,
`SECRET_KEY`, or the SHA-256 digest of `SCANNER_SERVICE_TOKEN`, as used by the
gate). Claims are checked for exact `job_id`, organization, asset, target,
authorized scope, expiry, and audience before any network action. The gate is
queried at `GET {SCANNER_GATE_URL}/internal/authorize` with
`X-Scanner-Service-Token` for revocation; every failure fails closed. The proxy
repeats these checks independently.

## Safety

- DNS is re-resolved immediately before each dial and the IP is pinned; all
  addresses in an answer are checked against broad IPv4/IPv6 deny ranges.
- The authorized hostname is used only for `Host` and SNI. Redirects default to
  zero and every hop is reauthorized and re-pinned.
- Nmap runs as `/usr/bin/nmap` with `-sT -Pn -T2 --top-ports 20 --version-light`
  via `subprocess.run([...], shell=False, timeout=...)`; no scripts or user
  arguments.
- ZAP is passive-only and skipped with an explicit reason when disabled.
- Policy limits are clamped to hard ceilings independent of client input.

## Tests

```bash
python -m compileall -q scanner
python -m pytest scanner/tests -q
```

All tests use fakes and never contact third-party hosts.
