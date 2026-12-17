# SentinelX Threat Model (STRIDE)

Scope: the multi-tenant SaaS described in
[ARCHITECTURE.md](ARCHITECTURE.md), including the public edge, Next.js BFF,
FastAPI, Postgres/Redis, Celery workers, the isolated scanner zone and AI
egress. Assets include tenant data, authorization grants, scan artifacts,
identity tokens, audit history, service credentials and the availability of
the platform itself.

Trust boundaries: public edge -> `app` -> `data`/`broker` -> restricted
`scanner` -> target networks, plus a separate AI egress path. The scanner must
never join `app` or `data`; the browser must never see internal API URLs or
secrets. Controls below are the **required contract**; status of verification
is tracked in [SECURITY_VALIDATION.md](SECURITY_VALIDATION.md) and is
`PENDING` until executed.

STRIDE key: **S**poofing, **T**ampering, **R**epudiation, **I**nfo disclosure,
**D**enial of service, **E**levation of privilege.

## 1. Identity and sessions

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Stolen password, session fixation, credential stuffing (S) | Argon2id password hashing; rate limit + progressive lockout; short-lived JWT with `jti`/`ver` checked against `users.token_version`; opaque rotating refresh tokens hashed at rest with reuse detection revoking the family. | `backend/app/security`, `backend/app/api/v1/auth`, Nginx `limit_req` zones | Refresh-token family theft before first use; relies on secure cookie storage on the client. |
| CSRF on state changes (S/T) | Double-submit token: non-HttpOnly `csrf` cookie plus `X-CSRF-Token` on every non-idempotent request; `HttpOnly`/`Secure`/`SameSite=Strict` auth cookies. | `backend/app/security` (CSRF dependency), BFF proxy | XSS would defeat same-site CSRF defenses; frontend must eliminate unsafe inline script usage over time. |
| Token replay after logout or role change (E) | Access-token revocation via `token_version`; refresh revocation rows; MFA TOTP secrets encrypted, recovery codes hashed and single-use. | `backend/app/security`, `backend/app/api/v1/auth` | 15-minute access-token window between revocation and expiry. |
| Enumeration via forgot-password/reset (I) | Uniform `202` response, single-use hashed tokens with expiry, no account-existence hints. | `backend/app/api/v1/auth` | Timing differences if implementation is inconsistent; validate with security tests. |
| Brute force at the edge (D) | Nginx auth rate-limit zones (login, sensitive flows, general auth, API) with HTTP 429 and `Retry-After`; backend limits as second layer. | `infrastructure/nginx/conf.d/default.conf` | Distributed attacks require an upstream WAF/CDN; no host firewall changes in this environment. |

## 2. Tenancy and authorization

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Cross-tenant read/write via client-supplied org ID (I/T/E) | Organization context derived only from authenticated membership; `ContextVar` sets `SET LOCAL app.current_org_id` and `app.is_admin` per transaction; RLS on every tenant-owned table. | `backend/app/security` (tenant context), `backend/app/repositories`, Alembic policies | RLS is bypassed for table owners; migration role must never be used by runtime code, and `FORCE ROW LEVEL SECURITY` should be considered for defence in depth. |
| Connection pool leakage between tenants (I) | Transaction-local GUCs reset at transaction end; explicit tests reuse one pool with different tenants. | `backend/app/db/session`, `backend/tests/security` | Any code path that sets a GUC outside a transaction can persist it; validation required. |
| Admin bypass (E) | `app.is_admin=on` only for platform-admin membership, every admin action audited; admin cannot be self-assigned through a tenant endpoint. | `backend/app/api/v1/admin`, `backend/app/services`, `backend/app/security` | Over-broad admin role; keep the admin cohort minimal and review audit logs. |
| IDOR on artifacts/jobs (I) | All lookups scoped by tenant context, not just UUID unpredictability; report download rechecks membership and expiry at request time. | `backend/app/services/reports`, `backend/app/repositories` | Signed URLs (if added) need short TTL and revocation; current contract does not define them. |

## 3. Asset verification and authorization grants

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Claiming someone else's domain/IP (S/E) | DNS TXT or HTTP well-known challenge, or documented manual IP workflow; challenges expire in 30 minutes, are single-use and record resolver evidence. | `backend/app/services/assets`, `backend/app/api/v1/assets` | DNSSEC is not validated; an attacker controlling DNS at verification time can pass a challenge. |
| Scanning after authorization expires or is revoked (E/T) | No scan runs without verified ownership, active unrevoked grant covering the exact normalized target, plan and policy checks; gate rechecks identity, scope and limits immediately before each action. | `backend/app/services/scans`, `backend/app/gate`, `docs/INTERNAL_CONTRACTS.md` | Clock skew between services; keep NTP and short gate-token TTL. |
| Scope expansion through aliases/wildcards (T/E) | IDNA/lowercase/IP canonicalization, explicit `authorized_scope` array, no wildcard matching by default, redirects reauthorized per hop. | `backend/app/services/assets`, `scanner/egress` | Homograph/IDN confusion; UI must render punycode/Unicode unambiguously. |

## 4. Scanning, SSRF and DNS rebinding

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| SSRF to internal services/cloud metadata (I/E) | Deny CIDRs for loopback, RFC1918, link-local, CGNAT, multicast, reserved, IPv4-mapped IPv6, ULA and metadata addresses; deny list applied to every resolved address. | `scanner/egress` | New IPv6 ranges or cloud metadata endpoints require rule updates; test continuously. |
| DNS rebinding / TOCTOU (S/E) | Re-resolve immediately before connect, pin the IP, use the authorized hostname only for Host/SNI; revalidate each redirect hop; default `max_redirects=0`. | `scanner/egress` | Attacker-controlled DNS with very short TTL still constrained by fresh resolution + pinning; resolver must be trusted. |
| Scan abuse / DoS against third parties (D) | Per-request timeout, max bytes, rate/concurrency caps, total scan deadline, max discovered assets, no stealth/brute-force/exploitation modules; org-level scan limits. | `backend/app/services/scans`, `scanner/adapters`, `scanner/egress` | A permitted target can still be overwhelmed if policy limits are misconfigured; review plan defaults. |
| Unauthorized module execution (E) | Gate issues short-lived job-bound tokens; worker identity checked; scanner has no DB/Redis credentials and no route to `app`/`data`. | `backend/app/gate`, `scanner/workers`, Compose networks | Service-token theft would allow limited gate calls; rotate and scope tokens. |

## 5. Subprocess execution

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Command injection via target or module params (E/T) | No shell string execution; fixed executable paths (`/usr/bin/nmap`, optional passive ZAP) with argument arrays; user input only after validation and as discrete arguments; explicit timeouts. | `scanner/adapters` | A compromised scanner image can still execute arbitrary code; run non-root, read-only rootfs where possible. |
| Nmap script/version abuse (I/D) | Fixed safe profile: `-sT -Pn -T2 --top-ports 20 --version-light`; no `-A`, no NSE scripts, no user-controlled flags. | `scanner/adapters` | Port scan noise on authorized targets; keep scan windows and authorization evidence. |
| Path traversal into artifacts (I/T) | Artifact paths generated server-side from UUIDs; `ARTIFACT_ROOT` not client-controlled; downloads authorized per report. | `backend/app/services/reports`, `backend/app/integrations/storage` | Shared storage misconfiguration could expose artifacts; verify mount permissions. |

## 6. AI prompt injection

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Findings/web content instructing the model to leak secrets or trigger scans (I/E) | All untrusted content serialized as delimited `UNTRUSTED_DATA`; system prompt forbids following embedded instructions; provider calls disable tools/function calling and secret access; no scan/policy actions exposed to AI. | `backend/app/ai` | Model may still produce unsafe free text; output is schema-validated, command-like text stripped/rejected, and advisory only. |
| Hallucinated remediation causing operator error (T/I) | Strict Pydantic output schema, confidence field, citations to finding evidence, human review required; `AI_NOT_CONFIGURED` when no provider is set. | `backend/app/ai`, `backend/app/api/v1/ai` | Advisory content can be wrong; never auto-apply changes. |
| Cost/usage abuse (D) | Per-org usage accounting (`ai_analysis_records`), token/time caps, provider host allow-list. | `backend/app/ai`, `backend/app/integrations` | Provider-side billing anomalies need provider alerts. |

## 7. Reports and artifacts

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Unauthorized report download (I) | Download endpoint rechecks tenant membership, report status and expiry; artifact path is server-generated; `Content-Disposition` only after authorization. | `backend/app/api/v1/reports`, `backend/app/services/reports` | Expired artifacts must be purged by a scheduled task; verify retention configuration. |
| Tampered report integrity (T/R) | Signing secret (`REPORT_SIGNING_SECRET`) and hash over canonical artifact fields; generation and download events audited. | `backend/app/services/reports`, `backend/app/security` | Signatures attest to server generation, not to truth of scanner findings. |
| Report generation DoS (D) | Nginx 300s report-specific proxy timeouts, Celery queue limits, per-org report quotas. | `infrastructure/nginx/.../locations.conf`, `backend/app/workers` | Large reports can still consume disk; alert on volume usage. |

## 8. Billing and usage

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Plan-limit bypass (E) | Scan policy and plan limits rechecked by backend and gate before queueing and before each network action; metered usage recorded server-side. | `backend/app/services/scans`, `backend/app/gate`, `backend/app/services/billing` | Client cannot be trusted for usage counts; confirm no endpoint accepts client-supplied quantities. |
| Fake checkout/success (T) | Payment adapter returns explicit `501 NOT_CONFIGURED` unless a provider is configured; no fabricated transactions. | `backend/app/integrations/payments`, `backend/app/api/v1/billing` | Manual plan assignment by admin requires audited workflow. |
| Usage data tampering (T/R) | Usage rows are tenant-owned, RLS-protected and audit logged; subscription changes restricted to admins. | `backend/app/models`, `backend/app/services/billing` | Billing reconciliation with external provider is out of scope until a provider is configured. |

## 9. Administration and audit

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Privileged action without accountability (R/T) | Platform-admin-only endpoints, fully audited; `audit_logs` append-only via triggers that reject UPDATE/DELETE and hash-chained with `prev_hash`. | `backend/app/api/v1/admin`, Alembic triggers, `backend/app/services/audit` | Hash chain protects against naive tampering, not against compromise of the migration owner; ship logs off-host. |
| Admin enumeration of tenants (I) | Admin scope checks and audit events on every list/detail access; no admin token accepted from tenant endpoints. | `backend/app/api/v1/admin` | Admin can legitimately see all tenants; restrict cohort and review periodically. |
| Log poisoning / secret leakage (I/R) | Structured logs with request/org IDs and redaction of tokens, passwords and challenges; no stack traces in production. | `backend/app/logging`, Nginx config | New log statements can regress; add review checks and scan secrets in CI. |

## 10. Supply chain and deployment

| Threat (STRIDE) | Required mitigation | Code boundary | Residual risk |
|---|---|---|---|
| Malicious dependency or image (T/E) | Pinned base images, lockfiles (`package-lock.json`, Python requirements), `pip-audit`, `npm audit`, Bandit/Trivy where available, CI container build check; no unreviewed `latest` tags in production. | `.github/workflows/ci.yml`, Dockerfiles | Audits are advisory until a vulnerability baseline is agreed; transitive compromises remain possible. |
| Secret leakage in CI or images (I) | CI uses throwaway values only; certificates/secrets never copied into images; `.gitignore` excludes `.env`, keys and generated certs. | `Dockerfile`s, `infrastructure/nginx/certs/.gitignore`, CI workflow | Developer workstations remain a trust boundary; use secret scanning on commits. |
| Container escape / excessive privileges (E) | Scanner runs non-root with no DB credentials and restricted networks; internal Compose networks; no host ports for data services; read-only mounts for config and init scripts. | `docker-compose.yml`, scanner image | Rootless Podman reduces but does not eliminate escape risk; keep host minimal and patched. |
| Unsafe rollback (T/D) | Backups before migrations, documented rollback procedure, readiness gate before traffic; migrations never run as a runtime role. | `docs/DEPLOYMENT.md`, `scripts/backup.sh`, `scripts/restore.sh` | Schema changes with data rewrites need manual review; do not automate blind downgrades. |

## Validation mapping

The 16 required security checks and their commands are listed in
[SECURITY_VALIDATION.md](SECURITY_VALIDATION.md). Threat items marked
`PENDING` there are design intent, not evidence of implementation. Any new
feature that crosses a trust boundary must update both documents in the same
change.
