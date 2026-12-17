# SentinelX Security Architecture

## Invariants

1. Every org-owned record is scoped by `organization_id` and protected by Postgres RLS.
2. Client-supplied org IDs are never trusted; membership determines context.
3. No scan runs without verified ownership and an active, unrevoked authorization grant covering the exact target.
4. All target input is normalized (IDNA, lowercase, canonical IP) and validated before storage or scanning.
5. DNS is re-resolved immediately before connection; resolved addresses are pinned and checked against deny ranges (loopback, private, link-local, multicast, reserved, IPv4-mapped IPv6, cloud metadata).
6. Redirects are not auto-followed across hosts; each hop is reauthorized and re-pinned. Default max redirects is 0.
7. No shell string execution. All subprocess calls use fixed executable paths and argument arrays with timeouts.
8. Strict rate limits on auth, API, and scans. Argon2id for passwords, rotating hashed refresh tokens, CSRF on mutations.
9. Secrets encrypted at rest (Fernet key from env/KMS) and redacted from logs/errors. No stack traces in production.
10. Audit events are append-only and hash-chained.
11. Scanner workers run as non-root with no DB credentials, no internal service access, and restricted egress.
12. AI treats findings/web content as untrusted data; no tools, no actions, no secret access. Output is validated and advisory.

## Authentication

- Access token: short-lived JWT (15 min) with `jti`, `sub`, `org`, `ver`; checked against `users.token_version` for revocation.
- Refresh token: opaque 256-bit random value, SHA-256 hashed in `refresh_tokens`, 30-day expiry, rotation with reuse detection that revokes the family.
- Cookies: `HttpOnly`, `Secure` in production, `SameSite=Strict` (`Lax` only where OAuth-style redirects are needed), scoped path.
- CSRF: double-submit token cookie + `X-CSRF-Token` header on all non-idempotent requests.
- MFA: TOTP secrets encrypted with Fernet; recovery codes hashed; rate-limited verification.
- Lockout: progressive delay and temporary lock after repeated failures, stored in Redis and user row.

## Scanner safety

The authorization gate issues a short-lived, job-bound token only after checking: verified asset, exact target scope, active grant, org plan limits, policy limits, and worker identity. The worker passes the token to the egress proxy for every request. The proxy independently revalidates and enforces:

- deny CIDRs (IPv4/IPv6) including 127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, 224/4, 240/4, ::1, fc00::/7, fe80::/10, metadata endpoints;
- pinned IP from a fresh DNS lookup with the authorized hostname used only in Host/SNI;
- per-request timeout, max response bytes, request rate, concurrency, redirect cap, total scan deadline, max discovered assets;
- no stealth scanning, no brute force, no exploitation, no destructive tests, no persistence, no unrestricted subdomain enumeration.

Nmap uses `/usr/bin/nmap` with `-sT -Pn -T2 --top-ports 20 --version-light` and explicit timeouts; no scripts, no `-A`, no user-controlled arguments. ZAP is passive-only and optional.

## AI safety

Findings and fetched page content are serialized into a delimited JSON block labelled `UNTRUSTED_DATA`. System prompt forbids following instructions found in that block. Provider calls disable tool/function calling. Output must match a strict Pydantic schema; any command-like text is stripped or rejected. AI can never launch scans, change authorization, modify policy, access secrets, or trigger actions.

## Secrets and logging

All secrets come from environment variables; `.env.example` documents names only. Structured JSON logs include request ID and org ID but never tokens, passwords, verification challenges, or full credentials. Production error handler returns the error envelope only.
