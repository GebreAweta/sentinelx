# SentinelX API Specification (v1)

Base URL: `/api/v1`. OpenAPI: `/openapi.json`, Swagger UI: `/docs`.

## Conventions

- JSON request/response. All timestamps ISO-8601 UTC.
- Auth: secure HttpOnly cookies (`sid` access token, `refresh` token). State-changing requests require `X-CSRF-Token` from the non-HttpOnly `csrf` cookie.
- Error envelope: `{"error":{"code":"STRING_CODE","message":"Safe message","request_id":"uuid","details":{}}}`. Validation errors put field details in `details`.
- Pagination query: `page` (≥1), `page_size` (1–100), `sort` (e.g. `-created_at`), plus filters. Response: `{"items":[...],"meta":{"page":1,"page_size":20,"total":42,"has_next":true}}`.
- Rate limits per user/IP with `429` and `Retry-After`. Scans have separate org-level limits.
- No client-supplied organization ID is trusted. It is derived from the authenticated membership.

## Public authentication

| Method | Path | Notes |
|---|---|---|
| POST | `/auth/register` | `{email,password,full_name,organization_name}`; creates org with OWNER |
| POST | `/auth/login` | `{email,password,mfa_code?}`; sets cookies |
| POST | `/auth/logout` | Revokes refresh token; clears cookies |
| POST | `/auth/refresh` | Rotates refresh token; requires CSRF |
| POST | `/auth/forgot-password` | Always 202 to avoid user enumeration |
| POST | `/auth/reset-password` | `{token,password}` |
| POST | `/auth/verify-email` | `{token}` |
| POST | `/auth/mfa/setup` | Returns TOTP secret + otpauth URI (encrypted at rest) |
| POST | `/auth/mfa/activate` | `{code}`; returns recovery codes once |
| POST | `/auth/mfa/disable` | `{password,code}` |
| POST | `/auth/invitations/{token}/accept` | Accept org invite |

## Organizations and team

`GET/POST /organizations`, `GET/PATCH /organizations/{id}`, `GET/POST /organizations/{id}/invitations`, `DELETE /organizations/{id}/members/{user_id}`, `GET/PATCH /organizations/{id}/members/{user_id}`, `GET /organizations/{id}/scan-policy`, `PATCH /organizations/{id}/scan-policy`.

## Assets

`GET /assets`, `POST /assets` `{type,value,labels?}`, `GET /assets/{id}`, `DELETE /assets/{id}`, `POST /assets/{id}/verify` `{method,target?}`, `GET /assets/{id}/verification`, `POST /assets/{id}/revoke-authorization`.

Verification methods: `dns_txt`, `http_well_known`, `manual_ip`. Challenges expire in 30 minutes and are single-use. Evidence (resolver, raw answer, timestamp) is recorded.

## Scans

`POST /scans` `{asset_id,modules[],scheduled_for?}` → `202 {scan}`; `GET /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /scans/{id}/results`. Backend enforces verified ownership, active authorization, plan limits, and scan policy before queueing.

## Vulnerabilities

`GET /vulnerabilities` (filters: severity, status, asset_id, scan_id), `GET /vulnerabilities/{id}`, `PATCH /vulnerabilities/{id}` `{status,note?}` (status only: NEW/CONFIRMED/ACKNOWLEDGED/IN_PROGRESS/RESOLVED/REOPENED/FALSE_POSITIVE).

## Reports, dashboard, monitoring, billing, AI

- `GET/POST /reports`, `GET /reports/{id}`, `GET /reports/{id}/download`.
- `GET /dashboard/overview`, `GET /dashboard/trends?days=30`.
- `GET/POST/PATCH/DELETE /monitoring/rules`.
- `GET /billing/subscription`, `GET /billing/usage`, `GET /billing/plans`; payment checkout returns `501 NOT_CONFIGURED` unless a provider is configured.
- `POST /ai/analyze` `{finding_id|scan_id,mode}`; `POST /ai/remediation` `{finding_id}`. Returns structured advisory output; `503 AI_NOT_CONFIGURED` when no provider is set.

## Admin

`GET /admin`, `GET /admin/users`, `GET /admin/organizations`, `GET /admin/scans`, `GET /admin/audit-logs`, `GET /admin/system-health`. Platform-admin only, fully audited.

## Health

`GET /health` (liveness), `GET /ready` (DB, Redis, migration version, queue connectivity).
